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

#include <gtest/gtest.h>
#include <test_header.h>
#include <parameters.h>

#include "buffer_reclaim_param.h"

using namespace testing;
using namespace testing::ext;
namespace OHOS {
namespace Rosen {
namespace {
constexpr const char* PC_MODE_PARAM_KEY = "persist.sceneboard.ispcmode";

bool GetPcModeForTest()
{
    return system::GetBoolParameter(PC_MODE_PARAM_KEY, false);
}

void SetPcModeForTest(bool isPcMode)
{
    (void)system::SetParameter(PC_MODE_PARAM_KEY, isPcMode ? "true" : "false");
}
} // namespace

class BufferReclaimParamTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;

private:
    bool originPcMode_ = false;
};

void BufferReclaimParamTest::SetUpTestCase() {}
void BufferReclaimParamTest::TearDownTestCase() {}

void BufferReclaimParamTest::SetUp()
{
    // Save the original PC mode and reset to non-PC mode to avoid interference between cases
    originPcMode_ = GetPcModeForTest();
    SetPcModeForTest(false);
    BufferReclaimParam::GetInstance().SetBufferReclaimEnable(false);
}

void BufferReclaimParamTest::TearDown()
{
    BufferReclaimParam::GetInstance().SetBufferReclaimEnable(false);
    SetPcModeForTest(originPcMode_);
}

/**
 * @tc.name: SetBufferReclaimEnable
 * @tc.desc: Verify SetBufferReclaimEnable in PC mode, the switch is effective directly
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(BufferReclaimParamTest, SetBufferReclaimEnable, Function | SmallTest | Level1)
{
    SetPcModeForTest(true);

    BufferReclaimParam::GetInstance().SetBufferReclaimEnable(true);
    EXPECT_TRUE(BufferReclaimParam::GetInstance().IsBufferReclaimEnable());

    BufferReclaimParam::GetInstance().SetBufferReclaimEnable(false);
    EXPECT_FALSE(BufferReclaimParam::GetInstance().IsBufferReclaimEnable());
}

/**
 * @tc.name: IsBufferReclaimEnableWhenNonPcMode
 * @tc.desc: Verify buffer reclaim is force disabled in non-PC mode even if the feature switch is on
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(BufferReclaimParamTest, IsBufferReclaimEnableWhenNonPcMode, Function | SmallTest | Level1)
{
    SetPcModeForTest(false);
    ASSERT_FALSE(system::GetBoolParameter(PC_MODE_PARAM_KEY, true));

    BufferReclaimParam::GetInstance().SetBufferReclaimEnable(true);
    EXPECT_FALSE(BufferReclaimParam::GetInstance().IsBufferReclaimEnable());

    BufferReclaimParam::GetInstance().SetBufferReclaimEnable(false);
    EXPECT_FALSE(BufferReclaimParam::GetInstance().IsBufferReclaimEnable());
}

/**
 * @tc.name: IsBufferReclaimEnableWhenPcMode
 * @tc.desc: Verify buffer reclaim follows the feature switch in PC mode
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(BufferReclaimParamTest, IsBufferReclaimEnableWhenPcMode, Function | SmallTest | Level1)
{
    SetPcModeForTest(true);
    ASSERT_TRUE(system::GetBoolParameter(PC_MODE_PARAM_KEY, false));

    BufferReclaimParam::GetInstance().SetBufferReclaimEnable(true);
    EXPECT_TRUE(BufferReclaimParam::GetInstance().IsBufferReclaimEnable());

    BufferReclaimParam::GetInstance().SetBufferReclaimEnable(false);
    EXPECT_FALSE(BufferReclaimParam::GetInstance().IsBufferReclaimEnable());
}

/**
 * @tc.name: IsBufferReclaimEnableDefaultValue
 * @tc.desc: Verify the default value of the feature switch is disabled in both modes
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(BufferReclaimParamTest, IsBufferReclaimEnableDefaultValue, Function | SmallTest | Level1)
{
    SetPcModeForTest(false);
    EXPECT_FALSE(BufferReclaimParam::GetInstance().IsBufferReclaimEnable());

    SetPcModeForTest(true);
    EXPECT_FALSE(BufferReclaimParam::GetInstance().IsBufferReclaimEnable());
}

/**
 * @tc.name: IsBufferReclaimEnableSwitchPcModeDynamically
 * @tc.desc: Verify the result follows PC mode switching at runtime while the switch keeps on
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(BufferReclaimParamTest, IsBufferReclaimEnableSwitchPcModeDynamically, Function | SmallTest | Level1)
{
    BufferReclaimParam::GetInstance().SetBufferReclaimEnable(true);

    SetPcModeForTest(false);
    EXPECT_FALSE(BufferReclaimParam::GetInstance().IsBufferReclaimEnable());

    SetPcModeForTest(true);
    EXPECT_TRUE(BufferReclaimParam::GetInstance().IsBufferReclaimEnable());

    SetPcModeForTest(false);
    EXPECT_FALSE(BufferReclaimParam::GetInstance().IsBufferReclaimEnable());
}
} // namespace Rosen
} // namespace OHOS