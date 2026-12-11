/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "napi/n_class.h"
#include "util/object_manager.h"

namespace {
using OHOS::Rosen::NClass;
using OHOS::Rosen::ObjectManager;
using OHOS::Rosen::WebGLRenderingContextBasicBase;
void Check(bool condition)
{
    if (!condition) {
        std::fputs("WebGL ownership regression failed\n", stderr);
        std::abort();
    }
}

struct FakeObject {
    void* data = nullptr;
    napi_finalize finalizer = nullptr;
    void (*onConstruct)(napi_env) = nullptr;
    bool collected = false;
};
struct FakeEnv {
    std::vector<std::pair<void (*)(void*), void*>> hooks;
    int referencesCreated = 0;
    int referencesDeleted = 0;
    napi_env Value()
    {
        return reinterpret_cast<napi_env>(this);
    }
    void Cleanup()
    {
        auto pending = std::move(hooks);
        hooks.clear();
        for (auto it = pending.rbegin(); it != pending.rend(); ++it) {
            it->first(it->second);
        }
    }
    ~FakeEnv()
    {
        Cleanup();
    }
};
struct FakeReference {
    napi_env env;
    napi_value object;
};
thread_local napi_status g_wrapStatus = napi_ok;
std::atomic<int> g_destroyedCount { 0 };
struct TrackedEntity {
    ~TrackedEntity()
    {
        ++g_destroyedCount;
    }
};
struct OtherEntity {};

napi_value Value(FakeObject& object)
{
    return reinterpret_cast<napi_value>(&object);
}

void Finalize(napi_env env, FakeObject& object)
{
    object.finalizer(env, object.data, nullptr);
    object.data = nullptr;
    object.finalizer = nullptr;
}

void TestFailedWrap(napi_status status)
{
    FakeEnv env;
    FakeObject object;
    g_wrapStatus = status;
    int before = g_destroyedCount;
    Check(!NClass::SetEntityFor(env.Value(), Value(object), std::make_unique<TrackedEntity>()));
    Check(g_destroyedCount == before + 1);
    Check(object.data == nullptr && object.finalizer == nullptr);
    g_wrapStatus = napi_ok;
}

void TestNativeIdentity()
{
    FakeEnv first;
    FakeEnv second;
    FakeObject object;
    auto entity = std::make_unique<TrackedEntity>();
    auto* expected = entity.get();
    Check(NClass::SetEntityFor(first.Value(), Value(object), std::move(entity)));
    Check(NClass::GetEntityOf<TrackedEntity>(first.Value(), Value(object)) == expected);
    Check(NClass::GetEntityOf<OtherEntity>(first.Value(), Value(object)) == nullptr);
    Check(NClass::GetEntityOf<TrackedEntity>(second.Value(), Value(object)) == nullptr);
    FakeObject foreign;
    foreign.data = reinterpret_cast<void*>(1);
    Check(NClass::GetEntityOf<TrackedEntity>(first.Value(), Value(foreign)) == nullptr);
    int before = g_destroyedCount;
    Finalize(first.Value(), object);
    Check(g_destroyedCount == before + 1);
    Check(NClass::GetEntityOf<TrackedEntity>(first.Value(), Value(object)) == nullptr);
}

void RegisterNestedClass(napi_env env)
{
    static FakeObject nested;
    Check(NClass::SaveClass(env, "Nested", Value(nested)));
}

void TestEnvironmentCleanup()
{
    FakeObject firstConstructor;
    FakeObject secondConstructor;
    FakeObject instance;
    FakeEnv first;
    FakeEnv second;
    firstConstructor.onConstruct = RegisterNestedClass;
    Check(NClass::SaveClass(first.Value(), "SharedName", Value(firstConstructor)));
    Check(NClass::SaveClass(second.Value(), "SharedName", Value(secondConstructor)));
    Check(NClass::InstantiateClass(first.Value(), "SharedName", {}) == Value(firstConstructor));
    Check(NClass::InstantiateClass(second.Value(), "SharedName", {}) == Value(secondConstructor));
    Check(NClass::SetEntityFor(first.Value(), Value(instance), std::make_unique<TrackedEntity>()));
    first.Cleanup();
    Check(first.referencesCreated == first.referencesDeleted);
    Check(NClass::InstantiateClass(first.Value(), "SharedName", {}) == nullptr);
    Check(NClass::GetEntityOf<TrackedEntity>(first.Value(), Value(instance)) == nullptr);
    Check(NClass::InstantiateClass(second.Value(), "SharedName", {}) == Value(secondConstructor));
    Finalize(first.Value(), instance);
    second.Cleanup();
    Check(second.referencesCreated == second.referencesDeleted);
}

void TestContextIsolationAndPinning()
{
    FakeEnv first;
    FakeEnv second;
    int firstNative = 0;
    int secondNative = 0;
    auto* a = reinterpret_cast<WebGLRenderingContextBasicBase*>(&firstNative);
    auto* b = reinterpret_cast<WebGLRenderingContextBasicBase*>(&secondNative);
    auto& manager = ObjectManager::GetInstance();
    Check(manager.AddWebGLObject(first.Value(), false, "same-id", a));
    Check(manager.AddWebGLObject(second.Value(), true, "same-id", b));
    Check(manager.GetWebGLContext(first.Value(), false, "same-id") == nullptr);
    Check(manager.GetWebGLContext(first.Value(), false, "same-id", false) == a);
    Check(manager.GetWebGLContext(first.Value(), true, "same-id", false) == nullptr);
    Check(manager.GetWebGLContext(second.Value(), true, "same-id", false) == b);
    FakeObject live;
    napi_ref reference = nullptr;
    Check(napi_create_reference(first.Value(), Value(live), 0, &reference) == napi_ok);
    manager.SetContextReference(first.Value(), a, reference);
    Check(manager.GetWebGLContext(first.Value(), false, "same-id") == a);
    live.collected = true;
    Check(manager.GetWebGLContext(first.Value(), false, "same-id") == nullptr);
    manager.DeleteWebGLObject(first.Value(), false, a);
    manager.DeleteWebGLObject(second.Value(), true, b);
    Check(napi_delete_reference(first.Value(), reference) == napi_ok);
}

void TestContextCleanupBeforeFinalizer()
{
    FakeEnv env;
    int native = 0;
    auto* context = reinterpret_cast<WebGLRenderingContextBasicBase*>(&native);
    auto& manager = ObjectManager::GetInstance();
    Check(manager.AddWebGLObject(env.Value(), false, "closing", context));
    env.Cleanup();
    Check(manager.GetWebGLContext(env.Value(), false, "closing", false) == nullptr);
    manager.DeleteWebGLObject(env.Value(), false, context);
}

void TestConcurrentRegistries()
{
    constexpr int threadCount = 8;
    constexpr int iterations = 64;
    std::vector<std::thread> threads;
    int before = g_destroyedCount;
    for (int i = 0; i < threadCount; ++i) {
        threads.emplace_back([] {
            FakeEnv env;
            int native = 0;
            auto* context = reinterpret_cast<WebGLRenderingContextBasicBase*>(&native);
            auto& manager = ObjectManager::GetInstance();
            for (int iteration = 0; iteration < iterations; ++iteration) {
                FakeObject object;
                Check(NClass::SetEntityFor(env.Value(), Value(object), std::make_unique<TrackedEntity>()));
                Check(NClass::GetEntityOf<TrackedEntity>(env.Value(), Value(object)) == object.data);
                Check(manager.AddWebGLObject(env.Value(), true, "thread-id", context));
                Check(manager.GetWebGLContext(env.Value(), true, "thread-id", false) == context);
                Check(manager.IsWebGL2Context(context));
                manager.DeleteWebGLObject(env.Value(), true, context);
                Finalize(env.Value(), object);
            }
        });
    }
    for (auto& thread : threads) {
        thread.join();
    }
    Check(g_destroyedCount == before + threadCount * iterations);
}

void TestGlobalContextLimit()
{
    FakeEnv env;
    int native = 0;
    auto* context = reinterpret_cast<WebGLRenderingContextBasicBase*>(&native);
    auto& manager = ObjectManager::GetInstance();
    for (size_t i = 0; i < ObjectManager::MAX_WEBGL_CONTEXT_COUNT; ++i) {
        Check(manager.AddWebGLObject(env.Value(), false, std::to_string(i), context));
    }
    Check(!manager.AddWebGLObject(env.Value(), false, "over-limit", context));
    for (size_t i = 0; i < ObjectManager::MAX_WEBGL_CONTEXT_COUNT; ++i) {
        manager.DeleteWebGLObject(env.Value(), false, context);
    }
}
} // namespace

// These boundary substitutes retain references, cleanup order and finalizers;
// all registry and ownership decisions execute the production implementation.
extern "C" napi_status napi_wrap(napi_env, napi_value object, void* data, napi_finalize finalizer, void*, napi_ref*)
{
    if (g_wrapStatus == napi_ok) {
        auto* value = reinterpret_cast<FakeObject*>(object);
        value->data = data;
        value->finalizer = finalizer;
    }
    return g_wrapStatus;
}

extern "C" napi_status napi_unwrap(napi_env, napi_value object, void** data)
{
    auto* value = reinterpret_cast<FakeObject*>(object);
    if (value == nullptr || value->data == nullptr) {
        return napi_invalid_arg;
    }
    *data = value->data;
    return napi_ok;
}

extern "C" napi_status napi_add_env_cleanup_hook(napi_env env, void (*hook)(void*), void* data)
{
    auto& hooks = reinterpret_cast<FakeEnv*>(env)->hooks;
    for (const auto& existing : hooks) {
        Check(existing.first != hook || existing.second != data);
    }
    hooks.emplace_back(hook, data);
    return napi_ok;
}

extern "C" napi_status napi_create_reference(napi_env env, napi_value object, uint32_t, napi_ref* reference)
{
    ++reinterpret_cast<FakeEnv*>(env)->referencesCreated;
    *reference = reinterpret_cast<napi_ref>(new FakeReference { env, object });
    return napi_ok;
}

extern "C" napi_status napi_delete_reference(napi_env env, napi_ref reference)
{
    auto* value = reinterpret_cast<FakeReference*>(reference);
    Check(value->env == env);
    ++reinterpret_cast<FakeEnv*>(env)->referencesDeleted;
    delete value;
    return napi_ok;
}

extern "C" napi_status napi_get_reference_value(napi_env env, napi_ref reference, napi_value* result)
{
    auto* value = reinterpret_cast<FakeReference*>(reference);
    Check(value->env == env);
    *result = reinterpret_cast<FakeObject*>(value->object)->collected ? nullptr : value->object;
    return napi_ok;
}

extern "C" napi_status napi_new_instance(
    napi_env env, napi_value constructor, size_t, const napi_value*, napi_value* result)
{
    auto* object = reinterpret_cast<FakeObject*>(constructor);
    if (object->onConstruct != nullptr) {
        object->onConstruct(env);
    }
    *result = constructor;
    return napi_ok;
}

extern "C" napi_status napi_define_class(
    napi_env, const char*, size_t, napi_callback, void*, size_t, const napi_property_descriptor*, napi_value*)
{
    return napi_generic_failure;
}

int main()
{
    TestNativeIdentity();
    TestFailedWrap(napi_invalid_arg);
    TestFailedWrap(napi_pending_exception);
    TestFailedWrap(napi_generic_failure);
    TestEnvironmentCleanup();
    TestContextIsolationAndPinning();
    TestContextCleanupBeforeFinalizer();
    TestConcurrentRegistries();
    TestGlobalContextLimit();
    return 0;
}
