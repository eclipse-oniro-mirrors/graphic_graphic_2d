/*
 * Copyright (c) 2023 Huawei Device Co., Ltd.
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

#include "animation/rs_transition_effect.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Rosen {

class RSTransitionEffectTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

void RSTransitionEffectTest::SetUpTestCase() {}
void RSTransitionEffectTest::TearDownTestCase() {}
void RSTransitionEffectTest::SetUp() {}
void RSTransitionEffectTest::TearDown() {}

/**
 * @tc.name: Translate001
 * @tc.desc: Verify the Translate
 * @tc.type:FUNC
 */
HWTEST_F(RSTransitionEffectTest, Translate001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSTransitionEffectTest Translate001 start";
    Vector3f translate = { 0.0f, 0.0f, 0.0f };
    Vector3f translate1 = { 0.0f, 1.0f, 0.0f };
    Vector3f translate2 = { 0.0f, 0.0f, 1.0f };
    auto effect = RSTransitionEffect::Create();
    EXPECT_TRUE(effect != nullptr);
    effect->Translate(translate);
    EXPECT_TRUE(effect != nullptr);

    auto effect1 = RSTransitionEffect::Create();
    effect1->Translate(translate1);
    EXPECT_TRUE(effect1 != nullptr);

    auto effect2 = RSTransitionEffect::Create();
    effect2->Translate(translate2);
    EXPECT_TRUE(effect2 != nullptr);

    GTEST_LOG_(INFO) << "RSTransitionEffectTest Translate001 end";
}

/**
 * @tc.name: Rotate001
 * @tc.desc: Verify the Rotate
 * @tc.type:FUNC
 */
HWTEST_F(RSTransitionEffectTest, Rotate001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSTransitionEffectTest Rotate001 start";
    Vector4f axisAngle = { 0.0f, 0.0f, 0.0f, 0.0f };
    auto effect = RSTransitionEffect::Create();
    EXPECT_TRUE(effect != nullptr);
    effect->Rotate(axisAngle);
    EXPECT_TRUE(effect != nullptr);
    GTEST_LOG_(INFO) << "RSTransitionEffectTest Rotate001 end";
}

/**
 * @tc.name: Scale001
 * @tc.desc: Verify the Scale
 * @tc.type:FUNC
 */
HWTEST_F(RSTransitionEffectTest, Scale001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSTransitionEffectTest Scale001 start";
    Vector3f sca = { 1.0f, 1.0f, 1.0f};
    auto effect = RSTransitionEffect::Create();
    EXPECT_TRUE(effect != nullptr);
    effect->Scale(sca);
    EXPECT_TRUE(effect != nullptr);
    GTEST_LOG_(INFO) << "RSTransitionEffectTest Scale001 end";
}

/**
 * @tc.name: RSTransitionEffectConstructorTest
 * @tc.desc: Verify the RSTransitionEffect Constructor
 * @tc.type:FUNC
 */
HWTEST_F(RSTransitionEffectTest, RSTransitionEffectConstructorTest, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSTransitionEffectTest RSTransitionEffectConstructorTest start";
    auto transitionIn = RSTransitionEffect::Create();
    EXPECT_TRUE(transitionIn);
    auto transitionOut = RSTransitionEffect::Create();
    EXPECT_TRUE(transitionOut);
    auto transitionEffect = std::make_shared<RSTransitionEffect>(transitionIn, transitionOut);
    EXPECT_TRUE(transitionEffect);
    GTEST_LOG_(INFO) << "RSTransitionEffectTest RSTransitionEffectConstructorTest end";
}

/**
 * @tc.name: AsymmetricNullBoth001
 * @tc.desc: Verify Asymmetric returns non-null when both params are null
 * @tc.type:FUNC
 */
HWTEST_F(RSTransitionEffectTest, AsymmetricNullBoth001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSTransitionEffectTest AsymmetricNullBoth001 start";
    auto result = RSTransitionEffect::Asymmetric(nullptr, nullptr);
    EXPECT_NE(result, nullptr);
    GTEST_LOG_(INFO) << "RSTransitionEffectTest AsymmetricNullBoth001 end";
}

/**
 * @tc.name: AsymmetricNullIn001
 * @tc.desc: Verify Asymmetric returns non-null when transitionIn is null
 * @tc.type:FUNC
 */
HWTEST_F(RSTransitionEffectTest, AsymmetricNullIn001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSTransitionEffectTest AsymmetricNullIn001 start";
    auto validEffect = RSTransitionEffect::Create();
    auto result = RSTransitionEffect::Asymmetric(nullptr, validEffect);
    EXPECT_NE(result, nullptr);
    GTEST_LOG_(INFO) << "RSTransitionEffectTest AsymmetricNullIn001 end";
}

/**
 * @tc.name: AsymmetricNullOut001
 * @tc.desc: Verify Asymmetric returns non-null when transitionOut is null
 * @tc.type:FUNC
 */
HWTEST_F(RSTransitionEffectTest, AsymmetricNullOut001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSTransitionEffectTest AsymmetricNullOut001 start";
    auto validEffect = RSTransitionEffect::Create();
    auto result = RSTransitionEffect::Asymmetric(validEffect, nullptr);
    EXPECT_NE(result, nullptr);
    GTEST_LOG_(INFO) << "RSTransitionEffectTest AsymmetricNullOut001 end";
}

/**
 * @tc.name: AsymmetricBothValid001
 * @tc.desc: Verify Asymmetric returns non-null with valid params and correct effects
 * @tc.type:FUNC
 */
HWTEST_F(RSTransitionEffectTest, AsymmetricBothValid001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSTransitionEffectTest AsymmetricBothValid001 start";
    auto effectIn = RSTransitionEffect::Create()->Opacity(0.0f);
    auto effectOut = RSTransitionEffect::Create()->Scale({0.f, 0.f, 0.f});
    auto result = RSTransitionEffect::Asymmetric(effectIn, effectOut);
    EXPECT_NE(result, nullptr);
    EXPECT_FALSE(result->transitionInEffects_.empty());
    EXPECT_FALSE(result->transitionOutEffects_.empty());
    GTEST_LOG_(INFO) << "RSTransitionEffectTest AsymmetricBothValid001 end";
}

/**
 * @tc.name: Opacity001
 * @tc.desc: Verify Opacity(1.0f) skips empty transition effect and returns self
 * @tc.type:FUNC
 */
HWTEST_F(RSTransitionEffectTest, Opacity001, TestSize.Level1)
{
    auto effect = RSTransitionEffect::Create();
    ASSERT_TRUE(effect);
    size_t beforeIn = effect->transitionInEffects_.size();
    size_t beforeOut = effect->transitionOutEffects_.size();
    auto ret = effect->Opacity(1.0f);
    EXPECT_EQ(ret.get(), effect.get());
    EXPECT_EQ(effect->transitionInEffects_.size(), beforeIn);
    EXPECT_EQ(effect->transitionOutEffects_.size(), beforeOut);
}

/**
 * @tc.name: Opacity002
 * @tc.desc: Verify Opacity(0.5f) creates fade effect and appends to both in/out effects
 * @tc.type:FUNC
 */
HWTEST_F(RSTransitionEffectTest, Opacity002, TestSize.Level1)
{
    auto effect = RSTransitionEffect::Create();
    ASSERT_TRUE(effect);
    size_t beforeIn = effect->transitionInEffects_.size();
    size_t beforeOut = effect->transitionOutEffects_.size();
    auto ret = effect->Opacity(0.5f);
    EXPECT_EQ(ret.get(), effect.get());
    EXPECT_EQ(effect->transitionInEffects_.size(), beforeIn + 1);
    EXPECT_EQ(effect->transitionOutEffects_.size(), beforeOut + 1);
}
} // namespace Rosen
} // namespace OHOS
