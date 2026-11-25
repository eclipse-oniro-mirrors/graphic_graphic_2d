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
#include <gmock/gmock.h>
 
#include "display_engine/rs_display_effect_swing_control.h"
 
using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
namespace {
constexpr uintptr_t INVALID_EXT_LIB_HANDLE = 0xFFFFFFFF;
}

class MockRSDisplayEffectSwingControl : public RSDisplayEffectSwingControlInterface {
public:
    static std::shared_ptr<MockRSDisplayEffectSwingControl> GetInstance()
    {
        static auto instance = std::make_shared<MockRSDisplayEffectSwingControl>();
        return instance;
    }
 
    MOCK_METHOD(bool, Init, (), (override));
    MOCK_METHOD(void, SetSwingEnabled, (ScreenId screenId, bool enable), (override));
    MOCK_METHOD(bool, IsSwingRegistered, (ScreenId screenId), (override));
    MOCK_METHOD(SwingData, GetSwingData, (ScreenId screenId), (override));
};
 
class RSDisplayEffectSwingControlTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;

protected:
    RSDisplayEffectSwingControl& swingControl_ = RSDisplayEffectSwingControl::Get();
    RSDisplayEffectSwingControlInterface* savedInterface_ = nullptr;
    bool savedInited_ = false;
    void* savedExtLibHandle_ = nullptr;
    RSDisplayEffectSwingControl::CreateFunc savedCreate_ = nullptr;
    RSDisplayEffectSwingControl::DestroyFunc savedDestroy_ = nullptr;
};
 
void RSDisplayEffectSwingControlTest::SetUpTestCase() {}
void RSDisplayEffectSwingControlTest::TearDownTestCase() {}
void RSDisplayEffectSwingControlTest::SetUp()
{
    savedInterface_ = swingControl_.swingControlInterface_;
    savedInited_ = swingControl_.isInited_;
    savedExtLibHandle_ = swingControl_.extLibHandle_;
    savedCreate_ = swingControl_.create_;
    savedDestroy_ = swingControl_.destroy_;
}
void RSDisplayEffectSwingControlTest::TearDown()
{
    swingControl_.swingControlInterface_ = savedInterface_;
    swingControl_.isInited_ = savedInited_;
    swingControl_.extLibHandle_ = savedExtLibHandle_;
    swingControl_.create_ = savedCreate_;
    swingControl_.destroy_ = savedDestroy_;
}
 
/**
 * @tc.name: SwingControl001
 * @tc.desc: Test SwingControl class members
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDisplayEffectSwingControlTest, SwingControl001, TestSize.Level1)
{
    ScreenId screenId{};
    swingControl_.Init();
    swingControl_.SetSwingEnabled(screenId, false);
 
    auto mockRSDisplayEffectSwingControl = MockRSDisplayEffectSwingControl::GetInstance();
    swingControl_.swingControlInterface_ = mockRSDisplayEffectSwingControl.get();
    swingControl_.SetSwingEnabled(screenId, false);
}
 
/**
 * @tc.name: SwingControl002
 * @tc.desc: Test SwingControl IsSwingRegistered returns false with mock
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDisplayEffectSwingControlTest, SwingControl002, TestSize.Level1)
{
    auto mockRSDisplayEffectSwingControl = MockRSDisplayEffectSwingControl::GetInstance();
    swingControl_.swingControlInterface_ = mockRSDisplayEffectSwingControl.get();
    EXPECT_CALL(*mockRSDisplayEffectSwingControl, IsSwingRegistered(0)).WillOnce(Return(false));
    ASSERT_EQ(swingControl_.IsSwingRegistered(0), false);
}
 
/**
 * @tc.name: SwingControl003
 * @tc.desc: Test SwingControl IsSwingRegistered returns true with mock
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDisplayEffectSwingControlTest, SwingControl003, TestSize.Level1)
{
    auto mockRSDisplayEffectSwingControl = MockRSDisplayEffectSwingControl::GetInstance();
    swingControl_.swingControlInterface_ = mockRSDisplayEffectSwingControl.get();
    EXPECT_CALL(*mockRSDisplayEffectSwingControl, IsSwingRegistered(0)).WillOnce(Return(true));
    ASSERT_EQ(swingControl_.IsSwingRegistered(0), true);
}
 
/**
 * @tc.name: SwingControl004
 * @tc.desc: Test SwingControl GetSwingData with mock
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDisplayEffectSwingControlTest, SwingControl004, TestSize.Level1)
{
    auto mockRSDisplayEffectSwingControl = MockRSDisplayEffectSwingControl::GetInstance();
    swingControl_.swingControlInterface_ = mockRSDisplayEffectSwingControl.get();
    SwingData swingData  = {0.0f, 0.0f, 1.0f};
    EXPECT_CALL(*mockRSDisplayEffectSwingControl, GetSwingData(0)).WillOnce(Return(swingData));
    auto result = swingControl_.GetSwingData(0);
    EXPECT_FLOAT_EQ(result.eye_x, swingData.eye_x);
    EXPECT_FLOAT_EQ(result.eye_y, swingData.eye_y);
    EXPECT_FLOAT_EQ(result.eye_z, swingData.eye_z);
}

/**
 * @tc.name: SwingControl005
 * @tc.desc: Test Init fast return when inited and Deinit when not inited
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDisplayEffectSwingControlTest, SwingControl005, TestSize.Level1)
{
    swingControl_.isInited_ = false;
    swingControl_.Deinit();
    ASSERT_FALSE(swingControl_.isInited_);
 
    swingControl_.isInited_ = true;
    swingControl_.Init();
    ASSERT_TRUE(swingControl_.isInited_);
 
    swingControl_.isInited_ = false;
    swingControl_.extLibHandle_ = reinterpret_cast<void*>(INVALID_EXT_LIB_HANDLE);
    swingControl_.Init();
    ASSERT_FALSE(swingControl_.isInited_);
    ASSERT_EQ(swingControl_.extLibHandle_, reinterpret_cast<void*>(INVALID_EXT_LIB_HANDLE));
}
 
/**
 * @tc.name: SwingControl006
 * @tc.desc: Test Deinit when inited resets interface and library handle
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDisplayEffectSwingControlTest, SwingControl006, TestSize.Level1)
{
    auto mockRSDisplayEffectSwingControl = MockRSDisplayEffectSwingControl::GetInstance();
    swingControl_.swingControlInterface_ = mockRSDisplayEffectSwingControl.get();
    swingControl_.isInited_ = true;
    swingControl_.destroy_ = nullptr;
    swingControl_.Deinit();
    ASSERT_FALSE(swingControl_.isInited_);
    ASSERT_EQ(swingControl_.swingControlInterface_, nullptr);
    ASSERT_EQ(swingControl_.extLibHandle_, nullptr);
    ASSERT_EQ(swingControl_.create_, nullptr);
    ASSERT_EQ(swingControl_.destroy_, nullptr);
}
 
/**
 * @tc.name: SwingControl007
 * @tc.desc: Test SetSwingEnabled/IsSwingRegistered/GetSwingData without interface
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDisplayEffectSwingControlTest, SwingControl007, TestSize.Level1)
{
    ScreenId testScreenId = 7;
    swingControl_.swingControlInterface_ = nullptr;
 
    swingControl_.SetSwingEnabled(testScreenId, true);
    ASSERT_FALSE(swingControl_.IsSwingRegistered(testScreenId));
    SwingData swingData = swingControl_.GetSwingData(testScreenId);
    EXPECT_FLOAT_EQ(swingData.eye_x, 0.0f);
    EXPECT_FLOAT_EQ(swingData.eye_y, 0.0f);
    EXPECT_FLOAT_EQ(swingData.eye_z, 0.0f);
}
 
/**
 * @tc.name: SwingControl008
 * @tc.desc: Test SetSwingEnabled and GetSwingData with mock returning positive values
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSDisplayEffectSwingControlTest, SwingControl008, TestSize.Level1)
{
    ScreenId testScreenId = 8;
    auto mockRSDisplayEffectSwingControl = MockRSDisplayEffectSwingControl::GetInstance();
    swingControl_.swingControlInterface_ = mockRSDisplayEffectSwingControl.get();
 
    EXPECT_CALL(*mockRSDisplayEffectSwingControl, SetSwingEnabled(testScreenId, true)).Times(1);
    swingControl_.SetSwingEnabled(testScreenId, true);
 
    SwingData swingData = {0.5f, 1.5f, 2.5f};
    EXPECT_CALL(*mockRSDisplayEffectSwingControl, GetSwingData(testScreenId)).WillOnce(Return(swingData));
    auto result = swingControl_.GetSwingData(testScreenId);
    EXPECT_FLOAT_EQ(result.eye_x, 0.5f);
    EXPECT_FLOAT_EQ(result.eye_y, 1.5f);
    EXPECT_FLOAT_EQ(result.eye_z, 2.5f);
}
} // namespace OHOS::Rosen
