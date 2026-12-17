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

#ifndef ROSENRENDER_ROSEN_NCALSS
#define ROSENRENDER_ROSEN_NCALSS

#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <tuple>
#include <vector>

#include "napi/uni_header.h"

namespace OHOS {
namespace Rosen {
class NClass {
public:
    NClass(const NClass &) = delete;
    NClass &operator = (const NClass &) = delete;
    ~NClass();
    static NClass &GetInstance();

    static std::tuple<bool, napi_value> DefineClass(napi_env env, std::string className, napi_callback constructor,
        std::vector<napi_property_descriptor> &&properties);
    static bool SaveClass(napi_env env, std::string className, napi_value exClass);
    static napi_value InstantiateClass(napi_env env, std::string className, std::vector<napi_value> args);

    template<class T>
    static T* GetEntityOf(napi_env env, napi_value object)
    {
        if (env == nullptr || object == nullptr) {
            return nullptr;
        }
        void* entity = nullptr;
        if (napi_unwrap(env, object, &entity) != napi_ok || !HasEntity(env, entity, GetNativeType<T>())) {
            return nullptr;
        }
        return static_cast<T*>(entity);
    }

    template<class T>
    static bool SetEntityFor(napi_env env, napi_value object, std::unique_ptr<T> entity)
    {
        if (!RegisterEntity(env, entity.get(), GetNativeType<T>())) {
            return false;
        }
        napi_status status = napi_wrap(
            env, object, entity.get(),
            [](napi_env env, void* data, void* hint) {
                UnregisterEntity(env, data);
                delete static_cast<T*>(data);
            },
            nullptr, nullptr);
        if (status == napi_ok) {
            entity.release();
        } else {
            UnregisterEntity(env, entity.get());
        }
        return status == napi_ok;
    }

private:
    struct EnvClasses {
        std::map<std::string, napi_ref> constructors;
        std::map<void*, const void*> entities;
    };

    template<class T>
    static const void* GetNativeType()
    {
        // Writable storage keeps each template type distinct even with constant merging enabled.
        static char type;
        return &type;
    }
    static bool RegisterEntity(napi_env env, void* entity, const void* type);
    static bool HasEntity(napi_env env, void* entity, const void* type);
    static void UnregisterEntity(napi_env env, void* entity);
    static void CleanupEnv(void* data);
    EnvClasses* EnsureEnv(napi_env env);
    NClass() = default;
    std::map<napi_env, EnvClasses> environments_;
    std::mutex registryMutex_;
};
} // namespace Rosen
} // namespace OHOS
#endif // ROSENRENDER_ROSEN_NCALSS
