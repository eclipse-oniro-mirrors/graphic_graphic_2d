/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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

#include "ge_visual_effect_container.h"
#include "gtest/gtest.h"
#include "parcel.h" // Assumed definition of Parcel

#include "effect/rs_render_mask_base.h"
using namespace testing;
using namespace testing::ext;
namespace OHOS::Rosen {

class RSNGRenderMaskBaseTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};
void RSNGRenderMaskBaseTest::SetUpTestCase() {}
void RSNGRenderMaskBaseTest::TearDownTestCase() {}
void RSNGRenderMaskBaseTest::SetUp() {}
void RSNGRenderMaskBaseTest::TearDown() {}

/**
 * @tc.name: RSNGRenderMaskBaseCreateTest001
 * @tc.desc: Calling Create(RSNGEffectType::RIPPLE_MASK) should return a non-null RSNGRenderRippleMask instance
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderMaskBaseTest, RSNGRenderMaskBaseCreateTest001, TestSize.Level1)
{
    auto mask = RSNGRenderMaskBase::Create(RSNGEffectType::RIPPLE_MASK);
    ASSERT_NE(mask, nullptr);
    EXPECT_NE(std::static_pointer_cast<RSNGRenderRippleMask>(mask), nullptr);
}

/**
 * @tc.name: RSNGRenderMaskBaseCreateTest002
 * @tc.desc: Calling Create(RSNGEffectType::PIXEL_MAP_MASK) should return a non-null RSNGRenderPixelMapMask instance
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderMaskBaseTest, RSNGRenderMaskBaseCreateTest002, TestSize.Level1)
{
    auto mask = RSNGRenderMaskBase::Create(RSNGEffectType::PIXEL_MAP_MASK);
    ASSERT_NE(mask, nullptr);
    EXPECT_NE(std::static_pointer_cast<RSNGRenderPixelMapMask>(mask), nullptr);
}

/**
 * @tc.name: RSNGRenderMaskBaseCreateTest003
 * @tc.desc: Calling Create with an unknown RSNGEffectType should return nullptr
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderMaskBaseTest, RSNGRenderMaskBaseCreateTest003, TestSize.Level1)
{
    auto mask = RSNGRenderMaskBase::Create(static_cast<RSNGEffectType>(-1));
    EXPECT_EQ(mask, nullptr);
}

/**
 * @tc.name: RSNGRenderMaskBaseUnmarshallingTest001
 * @tc.desc: Unmarshalling an empty Parcel should immediately fail and return false
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderMaskBaseTest, RSNGRenderMaskBaseUnmarshallingTest001, TestSize.Level1)
{
    Parcel parcel;
    std::shared_ptr<RSNGRenderMaskBase> result;
    EXPECT_FALSE(RSNGRenderMaskBase::Unmarshalling(parcel, result));
}

/**
 * @tc.name: RSNGRenderMaskBaseUnmarshallingTest002
 * @tc.desc: If the first type in the Parcel is END_OF_CHAIN, Unmarshalling should succeed and result should be nullptr
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderMaskBaseTest, RSNGRenderMaskBaseUnmarshallingTest002, TestSize.Level1)
{
    Parcel parcel;
    RSNGEffectTypeUnderlying end = static_cast<RSNGEffectTypeUnderlying>(END_OF_CHAIN);
    parcel.WriteUint32(end);

    std::shared_ptr<RSNGRenderMaskBase> result;
    ASSERT_TRUE(RSNGRenderMaskBase::Unmarshalling(parcel, result));
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: RSNGRenderMaskBaseUnmarshallingTest003
 * @tc.desc: Writing one valid mask type but no parameters should cause OnUnmarshalling to fail and return false
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderMaskBaseTest, RSNGRenderMaskBaseUnmarshallingTest003, TestSize.Level1)
{
    Parcel parcel;
    RSNGEffectTypeUnderlying ripple = static_cast<RSNGEffectTypeUnderlying>(RSNGEffectType::RIPPLE_MASK);
    parcel.WriteUint32(ripple);

    std::shared_ptr<RSNGRenderMaskBase> result;
    EXPECT_FALSE(RSNGRenderMaskBase::Unmarshalling(parcel, result));
}

/**
 * @tc.name: RSNGRenderMaskBaseUnmarshallingTest004
 * @tc.desc: Marshalling and unmarshalling a two-node chain (RIPPLE_MASK -> PIXEL_MAP_MASK)
 *           should restore both node types in order with a nullptr chain tail.
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderMaskBaseTest, RSNGRenderMaskBaseUnmarshallingTest004, TestSize.Level1)
{
    auto head = RSNGRenderMaskBase::Create(RSNGEffectType::RIPPLE_MASK);
    auto next = RSNGRenderMaskBase::Create(RSNGEffectType::PIXEL_MAP_MASK);
    EXPECT_NE(head, nullptr);
    EXPECT_NE(next, nullptr);
    head->nextEffect_ = next;
    Parcel parcel;
    ASSERT_TRUE(head->Marshalling(parcel));

    std::shared_ptr<RSNGRenderMaskBase> result;
    ASSERT_TRUE(RSNGRenderMaskBase::Unmarshalling(parcel, result));
    ASSERT_NE(result, nullptr);
    EXPECT_EQ(result->GetType(), RSNGEffectType::RIPPLE_MASK);
    auto restoredNext = result->GetNext();
    ASSERT_NE(restoredNext, nullptr);
    EXPECT_EQ(restoredNext->GetType(), RSNGEffectType::PIXEL_MAP_MASK);
    EXPECT_EQ(restoredNext->GetNext(), nullptr);
}

/**
 * @tc.name: RSNGRenderMaskBaseCreateTest004
 * @tc.desc: Calling Create(WAVE_GRADIENT_MASK) should return a non-null RSNGRenderWaveGradientMask instance
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderMaskBaseTest, RSNGRenderMaskBaseCreateTest004, TestSize.Level1)
{
    auto mask = RSNGRenderMaskBase::Create(RSNGEffectType::WAVE_GRADIENT_MASK);
    EXPECT_NE(mask, nullptr);
    EXPECT_NE(std::static_pointer_cast<RSNGRenderWaveGradientMask>(mask), nullptr);
}

/**
 * @tc.name: RSNGRenderMaskBaseUnmarshallingTest005
 * @tc.desc: Writing one valid wave gradient mask type but no parameters should cause fail and return false
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderMaskBaseTest, RSNGRenderMaskBaseUnmarshallingTest005, TestSize.Level1)
{
    Parcel parcel;
    RSNGEffectTypeUnderlying waveGradient = static_cast<RSNGEffectTypeUnderlying>(RSNGEffectType::WAVE_GRADIENT_MASK);
    parcel.WriteUint32(waveGradient);
 
    std::shared_ptr<RSNGRenderMaskBase> result;
    EXPECT_FALSE(RSNGRenderMaskBase::Unmarshalling(parcel, result));
}

/**
 * @tc.name: RSNGRenderMaskBaseUnmarshallingTest006
 * @tc.desc: Test marshalling and unmarshalling with wave gradient mask in chain
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderMaskBaseTest, RSNGRenderMaskBaseUnmarshallingTest006, TestSize.Level1)
{
    auto head = RSNGRenderMaskBase::Create(RSNGEffectType::WAVE_GRADIENT_MASK);
    auto next = RSNGRenderMaskBase::Create(RSNGEffectType::RIPPLE_MASK);
    EXPECT_NE(head, nullptr);
    EXPECT_NE(next, nullptr);
    head->nextEffect_ = next;
    Parcel parcel;
    ASSERT_TRUE(head->Marshalling(parcel));

    std::shared_ptr<RSNGRenderMaskBase> result;
    ASSERT_TRUE(RSNGRenderMaskBase::Unmarshalling(parcel, result));
    ASSERT_NE(result, nullptr);
    EXPECT_EQ(result->GetType(), RSNGEffectType::WAVE_GRADIENT_MASK);
    auto restoredNext = result->GetNext();
    ASSERT_NE(restoredNext, nullptr);
    EXPECT_EQ(restoredNext->GetType(), RSNGEffectType::RIPPLE_MASK);
    EXPECT_EQ(restoredNext->GetNext(), nullptr);
}

/**
 * @tc.name: RSNGRenderMaskBaseCreateTest007
 * @tc.desc: Calling Create(DOUBLE_RIPPLE_MASK) should return a non-null RSNGRenderDoubleRippleMask instance
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderMaskBaseTest, RSNGRenderMaskBaseCreateTest007, TestSize.Level1)
{
    auto mask = RSNGRenderMaskBase::Create(RSNGEffectType::DOUBLE_RIPPLE_MASK);
    EXPECT_NE(mask, nullptr);
    EXPECT_NE(std::static_pointer_cast<RSNGRenderDoubleRippleMask>(mask), nullptr);
}

/**
 * @tc.name: RSNGRenderMaskBaseUnmarshallingTest008
 * @tc.desc: Writing one valid double ripple mask type but no parameters should cause fail and return false
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderMaskBaseTest, RSNGRenderMaskBaseUnmarshallingTest008, TestSize.Level1)
{
    Parcel parcel;
    RSNGEffectTypeUnderlying doubleRipple = static_cast<RSNGEffectTypeUnderlying>(RSNGEffectType::DOUBLE_RIPPLE_MASK);
    parcel.WriteUint32(doubleRipple);
 
    std::shared_ptr<RSNGRenderMaskBase> result;
    EXPECT_FALSE(RSNGRenderMaskBase::Unmarshalling(parcel, result));
}

/**
 * @tc.name: RSNGRenderMaskBaseUnmarshallingTest009
 * @tc.desc: Test marshalling and unmarshalling with double ripple mask in chain
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderMaskBaseTest, RSNGRenderMaskBaseUnmarshallingTest009, TestSize.Level1)
{
    auto head = RSNGRenderMaskBase::Create(RSNGEffectType::DOUBLE_RIPPLE_MASK);
    auto next = RSNGRenderMaskBase::Create(RSNGEffectType::RIPPLE_MASK);
    EXPECT_NE(head, nullptr);
    EXPECT_NE(next, nullptr);
    head->nextEffect_ = next;
    Parcel parcel;
    ASSERT_TRUE(head->Marshalling(parcel));

    std::shared_ptr<RSNGRenderMaskBase> result;
    ASSERT_TRUE(RSNGRenderMaskBase::Unmarshalling(parcel, result));
    ASSERT_NE(result, nullptr);
    EXPECT_EQ(result->GetType(), RSNGEffectType::DOUBLE_RIPPLE_MASK);
    auto restoredNext = result->GetNext();
    ASSERT_NE(restoredNext, nullptr);
    EXPECT_EQ(restoredNext->GetType(), RSNGEffectType::RIPPLE_MASK);
    EXPECT_EQ(restoredNext->GetNext(), nullptr);
}

} // namespace OHOS::Rosen