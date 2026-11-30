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

#ifndef OHOS_TEXT_ANI_NATIVE_REGISTRY_H
#define OHOS_TEXT_ANI_NATIVE_REGISTRY_H

#include <cstdint>
#include <mutex>
#include <type_traits>
#include <unordered_map>

namespace OHOS::Text::ANI {
/**
 * @brief White list of native instances owned by the text ANI module.
 *
 * ArkTS objects expose their native pointer as a 64-bit value that is writable from the ArkTS side
 * (public nativeObj field / public bindNative method), so a forged value must never be trusted.
 * Every native instance is registered with its class type id when it is created and removed when it
 * is destroyed; native entry points accept a pointer only when it is registered with the expected
 * type id. This blocks both arbitrary-address dereference and cross-class type confusion.
 */
class AniNativeRegistry final {
public:
    static AniNativeRegistry& GetInstance();

    void Register(const void* ptr, uint64_t typeId);
    void Unregister(const void* ptr) noexcept;

    /**
     * @brief Returns true when ptr is registered with exactly typeId.
     */
    bool Validate(const void* ptr, uint64_t typeId) const;

    /**
     * @brief Returns true when ptr belongs to any type registered by this module.
     */
    bool Contains(const void* ptr) const;

    /**
     * @brief Validates typeId and removes the entry atomically; used right before the instance is
     *        destroyed so a stale pointer cannot be released twice.
     */
    bool Take(const void* ptr, uint64_t typeId);

private:
    AniNativeRegistry() = default;
    ~AniNativeRegistry() = default;
    AniNativeRegistry(const AniNativeRegistry&) = delete;
    AniNativeRegistry& operator=(const AniNativeRegistry&) = delete;

    mutable std::mutex mutex_;
    std::unordered_map<const void*, uint64_t> entries_;
};

/**
 * @brief Resolves the registry type id of T. Classes that do not declare TYPE_ID (native types
 *        owned by other modules, e.g. Drawing::AniCanvas) get 0 and are validated by exclusion.
 */
template <typename T, typename = void>
struct AniNativeTypeId final {
    static constexpr uint64_t value = 0;
};

template <typename T>
struct AniNativeTypeId<T, std::void_t<decltype(T::TYPE_ID)>> final {
    static constexpr uint64_t value = T::TYPE_ID;
};
} // namespace OHOS::Text::ANI

#endif // OHOS_TEXT_ANI_NATIVE_REGISTRY_H
