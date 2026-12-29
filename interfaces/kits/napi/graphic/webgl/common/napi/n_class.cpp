/*
 * Copyright (c) 2021-2023 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "napi/n_class.h"

namespace OHOS {
namespace Rosen {
using namespace std;
NClass &NClass::GetInstance()
{
    // Environment cleanup hooks can run late in shutdown. The registry itself has process lifetime.
    static NClass* nClass = new NClass;
    return *nClass;
}

NClass::~NClass() = default;

NClass::EnvClasses* NClass::EnsureEnv(napi_env env)
{
    if (env == nullptr) {
        return nullptr;
    }
    auto result = environments_.try_emplace(env);
    if (result.second && napi_add_env_cleanup_hook(env, CleanupEnv, env) != napi_ok) {
        environments_.erase(result.first);
        return nullptr;
    }
    return &result.first->second;
}

void NClass::CleanupEnv(void* data)
{
    auto env = static_cast<napi_env>(data);
    auto& registry = GetInstance();
    EnvClasses classes;
    {
        lock_guard<std::mutex> lock(registry.registryMutex_);
        auto it = registry.environments_.find(env);
        if (it == registry.environments_.end()) {
            return;
        }
        classes = std::move(it->second);
        registry.environments_.erase(it);
    }
    // The hook runs while env is valid; never call NAPI from the process static destructor.
    for (const auto& item : classes.constructors) {
        (void)napi_delete_reference(env, item.second);
    }
}

bool NClass::RegisterEntity(napi_env env, void* entity, const void* type)
{
    if (entity == nullptr) {
        return false;
    }
    auto& registry = GetInstance();
    lock_guard<std::mutex> lock(registry.registryMutex_);
    auto* classes = registry.EnsureEnv(env);
    return classes != nullptr && classes->entities.emplace(entity, type).second;
}

bool NClass::HasEntity(napi_env env, void* entity, const void* type)
{
    auto& registry = GetInstance();
    lock_guard<std::mutex> lock(registry.registryMutex_);
    auto it = registry.environments_.find(env);
    if (it == registry.environments_.end()) {
        return false;
    }
    auto object = it->second.entities.find(entity);
    return object != it->second.entities.end() && object->second == type;
}

void NClass::UnregisterEntity(napi_env env, void* entity)
{
    auto& registry = GetInstance();
    lock_guard<std::mutex> lock(registry.registryMutex_);
    auto it = registry.environments_.find(env);
    if (it != registry.environments_.end()) {
        it->second.entities.erase(entity);
    }
}

tuple<bool, napi_value> NClass::DefineClass(napi_env env, string className, napi_callback constructor,
    vector<napi_property_descriptor> &&properties)
{
    napi_value classValue = nullptr;
    napi_status status = napi_define_class(env, className.c_str(), className.length(), constructor, nullptr,
        properties.size(), properties.data(), &classValue);
    return { status == napi_ok, classValue };
}

bool NClass::SaveClass(napi_env env, string className, napi_value exClass)
{
    auto& registry = GetInstance();
    lock_guard<std::mutex> lock(registry.registryMutex_);
    auto* classes = registry.EnsureEnv(env);
    if (classes == nullptr) {
        return false;
    }
    if (classes->constructors.find(className) != classes->constructors.end()) {
        return true;
    }
    napi_ref constructor = nullptr;
    if (napi_create_reference(env, exClass, 1, &constructor) != napi_ok || constructor == nullptr) {
        return false;
    }
    classes->constructors.emplace(className, constructor);
    return true;
}

napi_value NClass::InstantiateClass(napi_env env, string className, vector<napi_value> args)
{
    auto& registry = GetInstance();
    napi_value constructor = nullptr;
    {
        lock_guard<std::mutex> lock(registry.registryMutex_);
        auto classes = registry.environments_.find(env);
        if (classes == registry.environments_.end()) {
            return nullptr;
        }
        auto it = classes->second.constructors.find(className);
        if (it == classes->second.constructors.end() ||
            napi_get_reference_value(env, it->second, &constructor) != napi_ok || constructor == nullptr) {
            return nullptr;
        }
    }
    // The local constructor handle stays rooted while JS runs, without holding the registry mutex.
    napi_value instance = nullptr;
    if (napi_new_instance(env, constructor, args.size(), args.data(), &instance) != napi_ok) {
        return nullptr;
    }
    return instance;
}
} // namespace Rosen
} // namespace OHOS
