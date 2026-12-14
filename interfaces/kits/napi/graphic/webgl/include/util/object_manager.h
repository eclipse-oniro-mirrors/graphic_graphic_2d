/*
 * Copyright (c) 2021-2023 Huawei Device Co., Ltd.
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

#ifndef WEBGL_OBJECT_MANAGER_H
#define WEBGL_OBJECT_MANAGER_H

#include <array>
#include <map>
#include <mutex>

#include "context/webgl_rendering_context_basic_base.h"

namespace OHOS {
namespace Rosen {
class ObjectManager {
public:
    static constexpr std::size_t MAX_WEBGL_CONTEXT_COUNT = 64;

    static ObjectManager& GetInstance()
    {
        // NAPI finalizers may run late; the non-owning registry must outlive them.
        static ObjectManager* manager = new ObjectManager;
        return *manager;
    }

    WebGLRenderingContextBasicBase* GetWebGLContext(
        napi_env env, bool webGL2, const std::string& contextId, bool requireReference = true)
    {
        std::lock_guard<std::recursive_mutex> lock(mutex_);
        auto environment = contexts_.find(env);
        if (environment == contexts_.end()) {
            return nullptr;
        }
        auto& objects = environment->second[webGL2 ? 1 : 0];
        auto it = objects.find(contextId);
        if (it == objects.end()) {
            return nullptr;
        }
        auto entry = it->second;
        if (entry.reference == nullptr) {
            return requireReference ? nullptr : entry.context;
        }
        // The handle is rooted in the caller's NAPI scope until the native callback returns.
        // A copied raw pointer alone would not protect the context after releasing the mutex.
        napi_value keepAlive = nullptr;
        if (napi_get_reference_value(env, entry.reference, &keepAlive) != napi_ok || keepAlive == nullptr) {
            return nullptr;
        }
        return entry.context;
    }

    bool AddWebGLObject(napi_env env, bool webGL2, const std::string& contextId, WebGLRenderingContextBasicBase* object)
    {
        if (env == nullptr || object == nullptr) {
            return false;
        }
        std::lock_guard<std::recursive_mutex> lock(mutex_);
        if (contextCount_ >= MAX_WEBGL_CONTEXT_COUNT) {
            return false;
        }
        // Keep empty environment entries until cleanup so the hook is installed only once.
        auto environment = contexts_.try_emplace(env);
        if (environment.second && napi_add_env_cleanup_hook(env, CleanupEnv, env) != napi_ok) {
            contexts_.erase(environment.first);
            return false;
        }
        auto& objects = environment.first->second[webGL2 ? 1 : 0];
        if (!objects.emplace(contextId, Entry { object, nullptr }).second) {
            return false;
        }
        ++contextCount_;
        return true;
    }

    void SetContextReference(napi_env env, WebGLRenderingContextBasicBase* object, napi_ref reference)
    {
        std::lock_guard<std::recursive_mutex> lock(mutex_);
        auto environment = contexts_.find(env);
        if (environment == contexts_.end()) {
            return;
        }
        for (auto& objects : environment->second) {
            for (auto& item : objects) {
                if (item.second.context == object) {
                    item.second.reference = reference;
                    return;
                }
            }
        }
    }

    bool IsWebGL2Context(const WebGLRenderingContextBasicBase* object) const
    {
        std::lock_guard<std::recursive_mutex> lock(mutex_);
        for (const auto& environment : contexts_) {
            for (const auto& item : environment.second[1]) {
                if (item.second.context == object) {
                    return true;
                }
            }
        }
        return false;
    }

    void DeleteWebGLObject(napi_env env, bool webGL2, WebGLRenderingContextBasicBase* object)
    {
        std::lock_guard<std::recursive_mutex> lock(mutex_);
        auto environment = contexts_.find(env);
        if (environment == contexts_.end()) {
            return;
        }
        auto& objects = environment->second[webGL2 ? 1 : 0];
        for (auto it = objects.begin(); it != objects.end(); ++it) {
            if (it->second.context == object) {
                objects.erase(it);
                --contextCount_;
                break;
            }
        }
    }

private:
    static constexpr size_t CONTEXT_VERSION_COUNT = 2;
    struct Entry {
        WebGLRenderingContextBasicBase* context;
        napi_ref reference;
    };
    static void CleanupEnv(void* data)
    {
        auto& manager = GetInstance();
        std::lock_guard<std::recursive_mutex> lock(manager.mutex_);
        auto environment = manager.contexts_.find(static_cast<napi_env>(data));
        if (environment == manager.contexts_.end()) {
            return;
        }
        for (const auto& objects : environment->second) {
            manager.contextCount_ -= objects.size();
        }
        // Wrappers own their objects and weak references; late finalizers may unregister again safely.
        manager.contexts_.erase(environment);
    }

    ObjectManager() = default;
    ObjectManager(const ObjectManager&) = delete;
    ObjectManager& operator=(const ObjectManager&) = delete;
    mutable std::recursive_mutex mutex_;
    std::map<napi_env, std::array<std::map<std::string, Entry>, CONTEXT_VERSION_COUNT>> contexts_;
    size_t contextCount_ = 0;
};
} // namespace Rosen
} // namespace OHOS
#endif // WEBGL_OBJECT_MANAGER_H
