/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "ani_text_utils.h"

#include <cstdarg>
#include <cstdint>
#include <fstream>
#include <new>
#include <sstream>
#include <string>

#include "ani_native_registry.h"
#include "typography_style.h"

namespace OHOS::Text::ANI {
namespace {
constexpr size_t FILE_HEAD_LENGTH = 7; // 7 is the size of "file://"
} // namespace

AniNativeRegistry& AniNativeRegistry::GetInstance()
{
    static AniNativeRegistry instance;
    return instance;
}

void AniNativeRegistry::Register(const void* ptr, uint64_t typeId)
{
    if (ptr == nullptr) {
        TEXT_LOGE("Register a null native object");
        return;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    entries_[ptr] = typeId;
}

void AniNativeRegistry::Unregister(const void* ptr) noexcept
{
    if (ptr == nullptr) {
        TEXT_LOGE("Unregister a null native object");
        return;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    entries_.erase(ptr);
}

bool AniNativeRegistry::Validate(const void* ptr, uint64_t typeId) const
{
    if (ptr == nullptr || typeId == 0) {
        return false;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = entries_.find(ptr);
    return it != entries_.end() && it->second == typeId;
}

bool AniNativeRegistry::Contains(const void* ptr) const
{
    if (ptr == nullptr) {
        return false;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    return entries_.find(ptr) != entries_.end();
}

bool AniNativeRegistry::Take(const void* ptr, uint64_t typeId)
{
    if (ptr == nullptr || typeId == 0) {
        return false;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = entries_.find(ptr);
    if (it == entries_.end() || it->second != typeId) {
        TEXT_LOGE("Take an unregistered native object");
        return false;
    }
    entries_.erase(it);
    return true;
}

ani_status AniTextUtils::ThrowBusinessError(ani_env* env, TextErrorCode errorCode, const char* message)
{
    ani_object aniError;
    ani_status status = AniTextUtils::CreateBusinessError(env, static_cast<int32_t>(errorCode), message, aniError);
    if (status != ANI_OK) {
        TEXT_LOGE("Failed to create business, status %{public}d", static_cast<int32_t>(status));
        return status;
    }
    status = env->ThrowError(static_cast<ani_error>(aniError));
    if (status != ANI_OK) {
        TEXT_LOGE("Fail to throw err, status %{public}d", static_cast<int32_t>(status));
        return status;
    }
    return ANI_OK;
}

ani_status AniTextUtils::CreateBusinessError(ani_env* env, int32_t error, const char* message, ani_object& err)
{
    ani_string aniMsg = AniTextUtils::CreateAniStringObj(env, message);
    ani_status status = env->Object_New(AniGlobalClass::GetInstance().businessError,
        AniGlobalMethod::GetInstance().businessErrorCtor, &err, aniMsg, AniTextUtils::CreateAniUndefined(env));
    if (status != ANI_OK) {
        TEXT_LOGE("Failed to new err, status %{public}d", static_cast<int32_t>(status));
        return status;
    }
    status = env->Object_SetPropertyByName_Int(err, "code", static_cast<ani_int>(error));
    if (status != ANI_OK) {
        TEXT_LOGE("Failed to set code, status %{public}d", static_cast<int32_t>(status));
        return status;
    }
    return ANI_OK;
}

ani_object AniTextUtils::CreateAniUndefined(ani_env* env)
{
    ani_ref aniRef = nullptr;
    ani_status status = env->GetUndefined(&aniRef);
    if (status != ANI_OK) {
        // Returning an uninitialised ref would hand the caller a wild pointer.
        TEXT_LOGE("Failed to get undefined, status %{public}d", static_cast<int32_t>(status));
        return nullptr;
    }
    return reinterpret_cast<ani_object>(aniRef);
}

bool AniTextUtils::IsUndefined(ani_env* env, ani_ref ref)
{
    ani_boolean isUndefined = 0;
    ani_status status = env->Reference_IsUndefined(ref, &isUndefined);
    if (status != ANI_OK) {
        TEXT_LOGE("Failed to check if undefined, status %{public}d", static_cast<int32_t>(status));
        return false;
    }
    return isUndefined != 0;
}

ani_object AniTextUtils::CreateAniArray(ani_env* env, size_t size)
{
    ani_object arrayObj = nullptr;
    if (env->Object_New(
        AniGlobalClass::GetInstance().aniArray, AniGlobalMethod::GetInstance().arrayCtor, &arrayObj, size)
        != ANI_OK) {
        TEXT_LOGE("Failed to create object Array");
        return CreateAniUndefined(env);
    }
    return arrayObj;
}

ani_object AniTextUtils::CreateAniMap(ani_env* env)
{
    ani_ref undefinedArgument = nullptr;
    ani_status status = env->GetUndefined(&undefinedArgument);
    if (status != ANI_OK) {
        TEXT_LOGE("Failed to get undefined argument, status %{public}d", static_cast<int32_t>(status));
        return CreateAniUndefined(env);
    }
    return AniTextUtils::CreateAniObject(
        env, AniGlobalClass::GetInstance().aniMap, AniGlobalMethod::GetInstance().map, undefinedArgument);
}

ani_object AniTextUtils::CreateAniOptionalEnum(ani_env* env, const ani_enum enumType, std::optional<ani_size> index)
{
    if (index.has_value()) {
        ani_object enumItem = AniTextUtils::CreateAniEnum(env, enumType, index.value());
        // Fall back to undefined so the caller never stores a null enum item in a property.
        return (enumItem != nullptr) ? enumItem : AniTextUtils::CreateAniUndefined(env);
    }
    return AniTextUtils::CreateAniUndefined(env);
}

ani_enum_item AniTextUtils::CreateAniEnum(ani_env* env, const ani_enum enumType, ani_size index)
{
    ani_enum_item enumItem = nullptr;
    ani_status status = env->Enum_GetEnumItemByIndex(enumType, index, &enumItem);
    if (status != ANI_OK) {
        TEXT_LOGE("Failed to create ani enum, status %{public}d", static_cast<int32_t>(status));
        return nullptr;
    }
    return enumItem;
}

ani_object AniTextUtils::CreateAniDoubleObj(ani_env* env, double val)
{
    return AniTextUtils::CreateAniObject(
        env, AniGlobalClass::GetInstance().aniDouble, AniGlobalMethod::GetInstance().doubleCtor, val);
}

ani_object AniTextUtils::CreateAniIntObj(ani_env* env, int val)
{
    return AniTextUtils::CreateAniObject(
        env, AniGlobalClass::GetInstance().aniInt, AniGlobalMethod::GetInstance().intCtor, val);
}

ani_object AniTextUtils::CreateAniBooleanObj(ani_env* env, bool val)
{
    return AniTextUtils::CreateAniObject(
        env, AniGlobalClass::GetInstance().aniBoolean, AniGlobalMethod::GetInstance().booleanCtor, val);
}

ani_string AniTextUtils::CreateAniStringObj(ani_env* env, const std::string& str)
{
    ani_string result_string{};
    env->String_NewUTF8(str.c_str(), str.size(), &result_string);
    return result_string;
}

ani_string AniTextUtils::CreateAniStringObj(ani_env* env, const std::u16string& str)
{
    ani_string result_string{};
    env->String_NewUTF16(reinterpret_cast<const uint16_t*>(str.c_str()), str.size(), &result_string);
    return result_string;
}

ani_status AniTextUtils::AniToStdStringUtf8(ani_env* env, const ani_string& str, std::string& utf8Str)
{
    ani_size strSize;
    ani_status status = env->String_GetUTF8Size(str, &strSize);
    if (status != ANI_OK) {
        TEXT_LOGE("Failed to get utf8 str size");
        return status;
    }

    strSize++;
    std::vector<char> buffer(strSize);
    char* utf8Buffer = buffer.data();

    ani_size bytesWritten = 0;
    status = env->String_GetUTF8(str, utf8Buffer, strSize, &bytesWritten);
    if (status != ANI_OK) {
        TEXT_LOGE("Failed to get utf8 str");
        return status;
    }

    utf8Buffer[bytesWritten] = '\0';
    utf8Str = std::string(utf8Buffer);
    return ANI_OK;
}

ani_status AniTextUtils::AniToStdStringUtf16(ani_env* env, const ani_string& str, std::u16string& utf16Str)
{
    ani_size strSize;
    ani_status status = env->String_GetUTF16Size(str, &strSize);
    if (status != ANI_OK) {
        TEXT_LOGE("Failed to get utf16 str size");
        return status;
    }

    strSize++;
    std::vector<uint16_t> buffer(strSize);
    uint16_t* utf16Buffer = buffer.data();

    ani_size bytesWritten = 0;
    status = env->String_GetUTF16(str, utf16Buffer, strSize, &bytesWritten);
    if (status != ANI_OK) {
        TEXT_LOGE("Failed to get utf16 str");
        return status;
    }
    utf16Buffer[bytesWritten] = '\0';
    utf16Str = std::u16string(reinterpret_cast<const char16_t*>(utf16Buffer), strSize - 1);
    return ANI_OK;
}

namespace {
// Upper bound for a single font file; anything larger is treated as a malformed file.
constexpr std::streamoff MAX_FONT_FILE_SIZE = 256LL * 1024 * 1024;

AniTextResult ProbeFontFileLength(std::ifstream& file, const std::string& filePath, std::streamoff& length)
{
    file.seekg(0, std::ios::end);
    if (file.fail()) {
        TEXT_LOGE("Failed to seek file:%{public}s", filePath.c_str());
        return AniTextResult::Error(MLB::ERROR_FILE_SEEK_FAILED);
    }
    // tellg returns a 64-bit stream position; storing it in int truncated files above 2GB into a
    // negative length. Keep the wide type and validate before narrowing.
    length = file.tellg();
    if (file.fail() || length < 0) {
        TEXT_LOGE("Failed to get file length:%{public}s", filePath.c_str());
        return AniTextResult::Error(MLB::ERROR_FILE_SIZE_FAILED);
    }
    if (length == 0) {
        // An empty file keeps reporting ERROR_FILE_EMPTY, as callers already distinguish it.
        TEXT_LOGE("File is empty: %{public}s", filePath.c_str());
        return AniTextResult::Error(MLB::ERROR_FILE_EMPTY);
    }
    if (length > MAX_FONT_FILE_SIZE) {
        TEXT_LOGE("File too large:%{public}s", filePath.c_str());
        return AniTextResult::Error(MLB::ERROR_FILE_SIZE_FAILED);
    }
    return AniTextResult::Success();
}
} // namespace

AniTextResult AniTextUtils::ReadFile(const std::string& filePath, size_t& dataLen, std::unique_ptr<uint8_t[]>& data)
{
    char realPath[PATH_MAX] = {0};
    if (realpath(filePath.c_str(), realPath) == nullptr) {
        TEXT_LOGE("Invalid filePath %{public}s", filePath.c_str());
        return AniTextResult::Error(MLB::ERROR_FILE_NOT_EXIST);
    }

    std::ifstream file(realPath);
    if (!file.is_open()) {
        TEXT_LOGE("Failed to open file:%{public}s", filePath.c_str());
        return AniTextResult::Error(MLB::ERROR_FILE_OPEN_FAILED);
    }
    std::streamoff length = 0;
    AniTextResult sizeResult = ProbeFontFileLength(file, filePath, length);
    if (!sizeResult.success) {
        file.close();
        return sizeResult;
    }
    dataLen = static_cast<size_t>(length);
    // The allocation site validates the size it is about to request.
    if (dataLen == 0 || dataLen > static_cast<size_t>(MAX_FONT_FILE_SIZE)) {
        TEXT_LOGE("Invalid allocation size: %{public}zu", dataLen);
        file.close();
        return AniTextResult::Error(MLB::ERROR_FILE_SIZE_FAILED);
    }
    data.reset(new (std::nothrow) uint8_t[dataLen]);
    if (data == nullptr) {
        TEXT_LOGE("Failed to allocate font buffer, size %{public}zu", dataLen);
        file.close();
        return AniTextResult::Error(MLB::ERROR_FILE_READ_FAILED);
    }
    file.seekg(0, std::ios::beg);
    file.read(reinterpret_cast<char*>(data.get()), dataLen);
    if (file.fail()) {
        return AniTextResult::Error(MLB::ERROR_FILE_READ_FAILED);
    }
    file.close();
    return AniTextResult::Success();
}

bool AniTextUtils::SplitAbsoluteFontPath(std::string& absolutePath)
{
    auto iter = absolutePath.find_first_of(':');
    if (iter == std::string::npos) {
        TEXT_LOGE("Failed to find separator in path:%{public}s", absolutePath.c_str());
        return false;
    }
    std::string head = absolutePath.substr(0, iter);
    if ((head == "file" && absolutePath.size() > FILE_HEAD_LENGTH)) {
        absolutePath = absolutePath.substr(iter + 3); // 3 means skip "://"
        // File path must start with 'file://', e.g., file:///path/to/font.ttf
        return true;
    }

    return false;
}

ani_status AniTextUtils::ReadOptionalField(
    ani_env* env, ani_object obj, const ani_method getPropertyMethod, ani_ref& ref)
{
    ani_status ret = env->Object_CallMethod_Ref(obj, getPropertyMethod, &ref);
    if (ret != ANI_OK) {
        TEXT_LOGE("Failed to get property, ret %{public}d", ret);
        return ret;
    }
    ani_boolean isUndefined;
    ret = env->Reference_IsUndefined(ref, &isUndefined);
    if (ret != ANI_OK) {
        TEXT_LOGE("Failed to check ref is undefined, ret %{public}d", ret);
        ref = nullptr;
        return ret;
    }

    if (isUndefined) {
        ref = nullptr;
    }
    return ret;
}

ani_status AniTextUtils::ReadOptionalDoubleField(
    ani_env* env, ani_object obj, const ani_method getPropertyMethod, double& value)
{
    ani_ref ref = nullptr;
    ani_status result = AniTextUtils::ReadOptionalField(env, obj, getPropertyMethod, ref);
    if (result == ANI_OK && ref != nullptr) {
        result = env->Object_CallMethod_Double(
            reinterpret_cast<ani_object>(ref), AniGlobalMethod::GetInstance().doubleGet, &value);
    }
    return result;
}

ani_status AniTextUtils::ReadOptionalIntField(
    ani_env* env, ani_object obj, const ani_method getPropertyMethod, int& value)
{
    ani_ref ref = nullptr;
    ani_status result = AniTextUtils::ReadOptionalField(env, obj, getPropertyMethod, ref);
    if (result == ANI_OK && ref != nullptr) {
        result = env->Object_CallMethod_Int(
            reinterpret_cast<ani_object>(ref), AniGlobalMethod::GetInstance().intGet, &value);
    }
    return result;
}

ani_status AniTextUtils::ReadOptionalStringField(
    ani_env* env, ani_object obj, const ani_method getPropertyMethod, std::string& str)
{
    ani_ref ref = nullptr;
    ani_status result = AniTextUtils::ReadOptionalField(env, obj, getPropertyMethod, ref);
    if (result != ANI_OK || ref == nullptr) {
        return result;
    }
    // The property is declared as string in ArkTS but arrives as a raw ref; a non-string value must
    // not be reinterpret_cast to ani_string.
    ani_boolean isString = ANI_FALSE;
    env->Object_InstanceOf(reinterpret_cast<ani_object>(ref), AniGlobalClass::GetInstance().aniString, &isString);
    if (!isString) {
        TEXT_LOGE("Optional field is not a string");
        return ANI_INVALID_ARGS;
    }
    return AniTextUtils::AniToStdStringUtf8(env, reinterpret_cast<ani_string>(ref), str);
}

ani_status AniTextUtils::ReadOptionalU16StringField(
    ani_env* env, ani_object obj, const ani_method getPropertyMethod, std::u16string& str)
{
    ani_ref ref = nullptr;
    ani_status result = AniTextUtils::ReadOptionalField(env, obj, getPropertyMethod, ref);
    if (result != ANI_OK || ref == nullptr) {
        return result;
    }
    // Same as the UTF-8 variant: verify the runtime type before treating the ref as a string.
    ani_boolean isString = ANI_FALSE;
    env->Object_InstanceOf(reinterpret_cast<ani_object>(ref), AniGlobalClass::GetInstance().aniString, &isString);
    if (!isString) {
        TEXT_LOGE("Optional field is not a string");
        return ANI_INVALID_ARGS;
    }
    return AniTextUtils::AniToStdStringUtf16(env, reinterpret_cast<ani_string>(ref), str);
}

ani_status AniTextUtils::ReadOptionalBoolField(
    ani_env* env, ani_object obj, const ani_method getPropertyMethod, bool& value)
{
    ani_ref ref = nullptr;
    ani_status result = AniTextUtils::ReadOptionalField(env, obj, getPropertyMethod, ref);
    if (result == ANI_OK && ref != nullptr) {
        ani_boolean aniBool;
        result = env->Object_CallMethod_Boolean(
            reinterpret_cast<ani_object>(ref), AniGlobalMethod::GetInstance().booleanGet, &aniBool);
        if (result == ANI_OK) {
            value = static_cast<bool>(aniBool);
        }
    }
    return result;
}

ani_status AniTextUtils::GetPropertyByCache_String(
    ani_env* env, ani_object obj, const ani_method getPropertyMethod, std::string& value)
{
    ani_ref ref = nullptr;
    ani_status result = env->Object_CallMethod_Ref(obj, getPropertyMethod, &ref);
    if (result == ANI_OK && ref != nullptr) {
        result = AniTextUtils::AniToStdStringUtf8(env, reinterpret_cast<ani_string>(ref), value);
    }
    return result;
}

ani_status AniTextUtils::GetPropertyByCache_U16String(
    ani_env* env, ani_object obj, const ani_method getPropertyMethod, std::u16string& value)
{
    ani_ref ref = nullptr;
    ani_status result = env->Object_CallMethod_Ref(obj, getPropertyMethod, &ref);
    if (result == ANI_OK && ref != nullptr) {
        result = AniTextUtils::AniToStdStringUtf16(env, reinterpret_cast<ani_string>(ref), value);
    }
    return result;
}
} // namespace OHOS::Text::ANI