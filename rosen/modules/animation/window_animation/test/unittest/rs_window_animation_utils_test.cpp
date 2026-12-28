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

#include "gtest/gtest.h"

#include "rs_window_animation_finished_callback.h"
#include "rs_window_animation_manager.h"
#include "rs_window_animation_target.h"
#include "rs_window_animation_utils.h"
#include "ui/rs_surface_node.h"

using namespace testing;
using namespace testing::ext;

extern "C" {
static napi_status g_napiWrapResult = napi_ok;

static napi_value FakeNapiValue()
{
    return reinterpret_cast<napi_value>(0x1234);
}

napi_status __wrap_napi_create_object(napi_env env, napi_value* result)
{
    if (env == nullptr || result == nullptr) {
        return napi_invalid_arg;
    }
    *result = FakeNapiValue();
    return napi_ok;
}

napi_status __wrap_napi_coerce_to_object(napi_env env, napi_value value, napi_value* result)
{
    if (env == nullptr || result == nullptr) {
        return napi_invalid_arg;
    }
    *result = FakeNapiValue();
    return napi_ok;
}

napi_status __wrap_napi_wrap(napi_env env, napi_value js_object, void* native_object,
    napi_finalize finalize_cb, void* finalize_hint, napi_ref* result)
{
    if (env == nullptr) {
        return napi_invalid_arg;
    }
    return g_napiWrapResult;
}

napi_status __wrap_napi_set_named_property(napi_env env, napi_value object,
    const char* utf8name, napi_value value)
{
    if (env == nullptr) {
        return napi_invalid_arg;
    }
    return napi_ok;
}

napi_status __wrap_napi_create_string_utf8(napi_env env, const char* str,
    size_t length, napi_value* result)
{
    if (env == nullptr || result == nullptr) {
        return napi_invalid_arg;
    }
    *result = FakeNapiValue();
    return napi_ok;
}

napi_status __wrap_napi_create_int32(napi_env env, int32_t value, napi_value* result)
{
    if (env == nullptr || result == nullptr) {
        return napi_invalid_arg;
    }
    *result = FakeNapiValue();
    return napi_ok;
}

napi_status __wrap_napi_create_uint32(napi_env env, uint32_t value, napi_value* result)
{
    if (env == nullptr || result == nullptr) {
        return napi_invalid_arg;
    }
    *result = FakeNapiValue();
    return napi_ok;
}

napi_status __wrap_napi_create_double(napi_env env, double value, napi_value* result)
{
    if (env == nullptr || result == nullptr) {
        return napi_invalid_arg;
    }
    *result = FakeNapiValue();
    return napi_ok;
}

napi_status __wrap_napi_create_function(napi_env env, const char* name, size_t length,
    napi_callback cb, void* data, napi_value* result)
{
    if (env == nullptr || result == nullptr) {
        return napi_invalid_arg;
    }
    *result = FakeNapiValue();
    return napi_ok;
}

napi_status __wrap_napi_get_null(napi_env env, napi_value* result)
{
    if (env == nullptr || result == nullptr) {
        return napi_invalid_arg;
    }
    *result = FakeNapiValue();
    return napi_ok;
}

napi_status __wrap_napi_get_undefined(napi_env env, napi_value* result)
{
    if (env == nullptr || result == nullptr) {
        return napi_invalid_arg;
    }
    *result = FakeNapiValue();
    return napi_ok;
}
}

napi_status napi_wrap_s(napi_env env, napi_value js_object, void* native_object,
    napi_finalize finalize_cb, void* finalize_hint, const napi_type_tag* type_tag, napi_ref* result)
{
    if (env == nullptr) {
        return napi_invalid_arg;
    }
    return g_napiWrapResult;
}
namespace OHOS {
namespace AbilityRuntime {
void BindNativeFunction(napi_env env, napi_value object, const char* name,
    const char* moduleName, napi_callback func)
{
    std::string fullName(moduleName);
    fullName += ".";
    fullName += name;
    napi_value result = nullptr;
    napi_create_function(env, fullName.c_str(), fullName.length(), func, nullptr, &result);
    napi_set_named_property(env, object, name, result);
}
}  // namespace AbilityRuntime
}  // namespace OHOS

namespace OHOS {
namespace Rosen {
class RSWindowAnimationUtilsTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

void RSWindowAnimationUtilsTest::SetUpTestCase() {}
void RSWindowAnimationUtilsTest::TearDownTestCase() {}
void RSWindowAnimationUtilsTest::SetUp()
{
    g_napiWrapResult = napi_ok;
}
void RSWindowAnimationUtilsTest::TearDown()
{
    g_napiWrapResult = napi_ok;
}

/**
 * @tc.name: CreateJsWindowAnimationTarget001
 * @tc.desc: Verify CreateJsWindowAnimationTarget with null target and null env
 * @tc.type: FUNC
 */
HWTEST_F(RSWindowAnimationUtilsTest, CreateJsWindowAnimationTarget001, TestSize.Level1)
{
    napi_env env = nullptr;
    sptr<RSWindowAnimationTarget> nullTarget = nullptr;
    auto result = RSWindowAnimationUtils::CreateJsWindowAnimationTarget(env, nullTarget);
    EXPECT_EQ(result, nullptr);

    RSSurfaceNodeConfig config;
    auto surfaceNode = RSSurfaceNode::Create(config, true);
    sptr<RSWindowAnimationTarget> target = new RSWindowAnimationTarget();
    ASSERT_NE(target, nullptr);
    target->surfaceNode_ = surfaceNode;
    target->bundleName_ = "test";
    target->abilityName_ = "test";
    target->windowBounds_ = RRect();
    target->windowId_ = 0;
    target->missionId_ = 0;

    int32_t refCountBefore = target->GetSptrRefCount();
    auto result2 = RSWindowAnimationUtils::CreateJsWindowAnimationTarget(env, target);
    EXPECT_EQ(result2, nullptr);
    EXPECT_EQ(target->GetSptrRefCount(), refCountBefore);
}

/**
 * @tc.name: CreateJsWindowAnimationTarget002
 * @tc.desc: Verify CreateJsWindowAnimationTarget when napi_wrap fails, DecStrongRef balances IncStrongRef
 * @tc.type: FUNC
 */
HWTEST_F(RSWindowAnimationUtilsTest, CreateJsWindowAnimationTarget002, TestSize.Level1)
{
    napi_env env = reinterpret_cast<napi_env>(0x1);
    RSSurfaceNodeConfig config;
    auto surfaceNode = RSSurfaceNode::Create(config, true);
    sptr<RSWindowAnimationTarget> target = new RSWindowAnimationTarget();
    ASSERT_NE(target, nullptr);
    target->surfaceNode_ = surfaceNode;
    target->bundleName_ = "test";
    target->abilityName_ = "test";
    target->windowBounds_ = RRect();
    target->windowId_ = 0;
    target->missionId_ = 0;

    int32_t refCountBefore = target->GetSptrRefCount();
    g_napiWrapResult = napi_invalid_arg;
    auto result = RSWindowAnimationUtils::CreateJsWindowAnimationTarget(env, target);
    EXPECT_NE(result, nullptr);
    EXPECT_EQ(target->GetSptrRefCount(), refCountBefore);
}

/**
 * @tc.name: CreateJsWindowAnimationFinishedCallback001
 * @tc.desc: Verify CreateJsWindowAnimationFinishedCallback with null callback and null env
 * @tc.type: FUNC
 */
HWTEST_F(RSWindowAnimationUtilsTest, CreateJsWindowAnimationFinishedCallback001, TestSize.Level1)
{
    napi_env env = nullptr;
    sptr<RSIWindowAnimationFinishedCallback> nullCallback = nullptr;
    auto result = RSWindowAnimationUtils::CreateJsWindowAnimationFinishedCallback(env, nullCallback);
    EXPECT_EQ(result, nullptr);

    sptr<RSWindowAnimationFinishedCallback> callback = new RSWindowAnimationFinishedCallback(nullptr);
    ASSERT_NE(callback, nullptr);
    int32_t refCountBefore = callback->GetSptrRefCount();
    auto result2 = RSWindowAnimationUtils::CreateJsWindowAnimationFinishedCallback(env, callback);
    EXPECT_EQ(result2, nullptr);
    EXPECT_EQ(callback->GetSptrRefCount(), refCountBefore);
}

/**
 * @tc.name: CreateJsWindowAnimationFinishedCallback002
 * @tc.desc: Verify CreateJsWindowAnimationFinishedCallback when napi_wrap fails,
 *           DecStrongRef balances IncStrongRef
 * @tc.type: FUNC
 */
HWTEST_F(RSWindowAnimationUtilsTest, CreateJsWindowAnimationFinishedCallback002, TestSize.Level1)
{
    napi_env env = reinterpret_cast<napi_env>(0x1);
    sptr<RSWindowAnimationFinishedCallback> callback = new RSWindowAnimationFinishedCallback(nullptr);
    ASSERT_NE(callback, nullptr);
    int32_t refCountBefore = callback->GetSptrRefCount();
    g_napiWrapResult = napi_invalid_arg;
    auto result = RSWindowAnimationUtils::CreateJsWindowAnimationFinishedCallback(env, callback);
    EXPECT_NE(result, nullptr);
    EXPECT_EQ(callback->GetSptrRefCount(), refCountBefore);
}

/**
 * @tc.name: Init001
 * @tc.desc: Verify RSWindowAnimationManager::Init with null env and null exportObj
 * @tc.type: FUNC
 */
HWTEST_F(RSWindowAnimationUtilsTest, Init001, TestSize.Level1)
{
    auto result = RSWindowAnimationManager::Init(nullptr, nullptr);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: Init002
 * @tc.desc: Verify RSWindowAnimationManager::Init returns nullptr when napi_wrap fails
 * @tc.type: FUNC
 */
HWTEST_F(RSWindowAnimationUtilsTest, Init002, TestSize.Level1)
{
    napi_env env = reinterpret_cast<napi_env>(0x1);
    napi_value exportObj = reinterpret_cast<napi_value>(0x2);
    g_napiWrapResult = napi_invalid_arg;
    auto result = RSWindowAnimationManager::Init(env, exportObj);
    EXPECT_EQ(result, nullptr);
}
} // namespace Rosen
} // namespace OHOS
