/*
 * Copyright (C) 2026 Huawei Device Co., Ltd.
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

#include <gtest/gtest.h>

#include <cstdarg>
#include <cstdint>
#include <string>

#include "ani.h"
#include "ui_effect_taihe_utils.h"

using namespace testing;
using namespace testing::ext;

namespace {
constexpr uintptr_t TUPLE_OPAQUE = 0x1234;
constexpr int UNBOX_VALUE_COUNT = 3;
constexpr ani_double UNBOX_VALUES[UNBOX_VALUE_COUNT] = { 1.0, 2.0, 3.0 };

ani_class g_tupleClass = reinterpret_cast<ani_class>(0x11);
ani_class g_doubleClass = reinterpret_cast<ani_class>(0x22);
ani_method g_toDoubleMethod = reinterpret_cast<ani_method>(0x33);
ani_ref g_tupleItem = reinterpret_cast<ani_ref>(0x44);

struct __ani_interaction_api g_interactionApi = {};
ani_env g_aniEnv = {};

struct MockAniState {
    ani_status nullishStatus = ANI_OK;
    bool nullish = false;
    ani_status instanceStatus = ANI_OK;
    bool isDouble = true;
    int nullishCalls = 0;
    int doubleChecks = 0;
    int unboxCalls = 0;

    uintptr_t Opaque() const
    {
        return TUPLE_OPAQUE;
    }
};
MockAniState* g_state = nullptr;

ani_status MockFindClass(ani_env*, const char* name, ani_class* result)
{
    if (std::string(name) == "std.core.Tuple") {
        *result = g_tupleClass;
        return ANI_OK;
    }
    if (std::string(name) == "std.core.Double") {
        *result = g_doubleClass;
        return ANI_OK;
    }
    return ANI_NOT_FOUND;
}

ani_status MockReferenceIsNullishValue(ani_env*, ani_ref, ani_boolean* result)
{
    ++g_state->nullishCalls;
    if (g_state->nullishStatus != ANI_OK) {
        return g_state->nullishStatus;
    }
    *result = g_state->nullish ? ANI_TRUE : ANI_FALSE;
    return ANI_OK;
}

ani_status MockObjectInstanceOf(ani_env*, ani_object, ani_type type, ani_boolean* result)
{
    if (reinterpret_cast<ani_class>(type) == g_doubleClass) {
        ++g_state->doubleChecks;
        if (g_state->instanceStatus != ANI_OK) {
            return g_state->instanceStatus;
        }
        *result = g_state->isDouble ? ANI_TRUE : ANI_FALSE;
        return ANI_OK;
    }
    *result = ANI_TRUE;
    return ANI_OK;
}

ani_status MockClassFindMethod(ani_env*, ani_class, const char*, const char*, ani_method* result)
{
    *result = g_toDoubleMethod;
    return ANI_OK;
}

ani_status MockObjectGetFieldByNameRef(ani_env*, ani_object, const char*, ani_ref* result)
{
    *result = g_tupleItem;
    return ANI_OK;
}

ani_status MockObjectCallMethodDoubleV(ani_env*, ani_object, ani_method, ani_double* result, va_list)
{
    *result = UNBOX_VALUES[g_state->unboxCalls % UNBOX_VALUE_COUNT];
    ++g_state->unboxCalls;
    return ANI_OK;
}

void InstallMockAniApi()
{
    g_interactionApi.FindClass = &MockFindClass;
    g_interactionApi.Reference_IsNullishValue = &MockReferenceIsNullishValue;
    g_interactionApi.Object_InstanceOf = &MockObjectInstanceOf;
    g_interactionApi.Class_FindMethod = &MockClassFindMethod;
    g_interactionApi.Object_GetFieldByName_Ref = &MockObjectGetFieldByNameRef;
    g_interactionApi.Object_CallMethod_Double_V = &MockObjectCallMethodDoubleV;
    g_aniEnv.c_api = &g_interactionApi;
}
} // namespace

namespace taihe {
// Test stub: libuieffect_taihe_native only exports ANI_Constructor, so the test
// target compiles ui_effect_taihe_utils.cpp directly and provides get_env here.
ani_env* get_env()
{
    return &g_aniEnv;
}
} // namespace taihe

namespace ANI::UIEffect {
class UIEffectTaiheUtilsTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp() override
    {
        InstallMockAniApi();
        vm_ = {};
        g_state = &vm_.env;
    }
    void TearDown() override {}

    struct MockVm {
        MockAniState env;
    };

    MockVm vm_;
};

/*
 * @tc.name: ConvertVector2fTupleNullishCheck001
 * @tc.desc: Verify IsDoubleTupleItem nullish guards via ConvertVector2fFromAniTuple.
 */
HWTEST_F(UIEffectTaiheUtilsTest, ConvertVector2fTupleNullishCheck, TestSize.Level1)
{
    auto& env = vm_.env;
    OHOS::Rosen::Vector2f out;

    env.nullishStatus = ANI_ERROR;
    EXPECT_FALSE(ConvertVector2fFromAniTuple(out, env.Opaque()));
    EXPECT_EQ(env.nullishCalls, 1);
    EXPECT_EQ(env.doubleChecks, 0);
    EXPECT_EQ(env.unboxCalls, 0);

    env.nullishStatus = ANI_OK;
    env.nullish = true;
    EXPECT_FALSE(ConvertVector2fFromAniTuple(out, env.Opaque()));
    EXPECT_EQ(env.nullishCalls, 2);
    EXPECT_EQ(env.doubleChecks, 0);
    EXPECT_EQ(env.unboxCalls, 0);

    env.nullish = false;
    ASSERT_TRUE(ConvertVector2fFromAniTuple(out, env.Opaque()));
    EXPECT_EQ(env.nullishCalls, 4);
    EXPECT_EQ(env.doubleChecks, 2);
    EXPECT_EQ(env.unboxCalls, 2);
    EXPECT_FLOAT_EQ(out.x_, 1.0f);
    EXPECT_FLOAT_EQ(out.y_, 2.0f);
}

/*
 * @tc.name: ConvertVector3fTupleDoubleCheck001
 * @tc.desc: Verify IsDoubleTupleItem instance type guards via ConvertVector3fFromAniTuple.
 */
HWTEST_F(UIEffectTaiheUtilsTest, ConvertVector3fTupleDoubleCheck, TestSize.Level1)
{
    auto& env = vm_.env;
    OHOS::Rosen::Vector3f out;

    env.instanceStatus = ANI_ERROR;
    EXPECT_FALSE(ConvertVector3fFromAniTuple(out, env.Opaque()));
    EXPECT_EQ(env.doubleChecks, 1);
    EXPECT_EQ(env.unboxCalls, 0);

    env.instanceStatus = ANI_OK;
    env.isDouble = false;
    EXPECT_FALSE(ConvertVector3fFromAniTuple(out, env.Opaque()));
    EXPECT_EQ(env.doubleChecks, 2);
    EXPECT_EQ(env.unboxCalls, 0);

    env.isDouble = true;
    ASSERT_TRUE(ConvertVector3fFromAniTuple(out, env.Opaque()));
    EXPECT_EQ(env.doubleChecks, 5);
    EXPECT_EQ(env.unboxCalls, 3);
    EXPECT_FLOAT_EQ(out.x_, 1.0f);
    EXPECT_FLOAT_EQ(out.y_, 2.0f);
    EXPECT_FLOAT_EQ(out.z_, 3.0f);
}
} // namespace ANI::UIEffect
