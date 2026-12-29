/*
 * Copyright (c) 2022 Huawei Device Co., Ltd.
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

#include <algorithm>
#include <cstring>
#include <cmath>
#include <limits>
#include "gtest/gtest.h"

#include "animation/rs_render_path_animation.h"
#include "animation/rs_steps_interpolator.h"
#include "common/rs_vector2.h"
#include "common/rs_vector4.h"
#include "modifier/rs_render_property.h"
#include "pipeline/rs_canvas_render_node.h"
#include "render/rs_path.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Rosen {
class RSRenderPathAnimationMock : public RSRenderPathAnimation {
public:
    explicit RSRenderPathAnimationMock(AnimationId id, const PropertyId& propertyId,
    const std::shared_ptr<RSRenderPropertyBase>& originPosition,
    const std::shared_ptr<RSRenderPropertyBase>& startPosition,
    const std::shared_ptr<RSRenderPropertyBase>& endPosition, float originRotation,
    const std::shared_ptr<RSPath>& animationPath) : RSRenderPathAnimation(id,
        propertyId, originPosition, startPosition, endPosition, originRotation, animationPath) {}
    ~RSRenderPathAnimationMock() = default;

    bool OnAnimate(float fraction) override
    {
        RSRenderPathAnimation::OnAnimate(fraction);
        return false;
    }

    void OnRemoveOnCompletion() override
    {
        RSRenderPathAnimation::OnRemoveOnCompletion();
    }

    void InitValueEstimator() override
    {
        RSRenderPathAnimation::InitValueEstimator();
    }

    void OnAttach() override
    {
        RSRenderPathAnimation::OnAttach();
    }

    void OnDetach() override
    {
        RSRenderPathAnimation::OnDetach();
    }
};

class RSRenderPathAnimationTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;

    static constexpr uint64_t ANIMATION_ID = 12345;
    static constexpr uint64_t PROPERTY_ID = 54321;
    const Vector2f PATH_ANIMATION_DEFAULT_VALUE = Vector2f(0.f, 0.f);
    const Vector2f PATH_ANIMATION_START_VALUE = Vector2f(0.f, 0.f);
    const Vector2f PATH_ANIMATION_END_VALUE = Vector2f(500.f, 500.f);
    const Vector4f PATH_ANIMATION_DEFAULT_4F_VALUE = Vector4f(0.f, 0.f, 0.f, 0.f);
    const Vector4f PATH_ANIMATION_START_4F_VALUE = Vector4f(0.f, 0.f, 0.f, 0.f);
    const Vector4f PATH_ANIMATION_END_4F_VALUE = Vector4f(500.f, 500.f, 500.f, 500.f);
    const std::string ANIMATION_PATH = "L350 0 L150 100";
    const int errorRotationMode = 10;
};

void RSRenderPathAnimationTest::SetUpTestCase() {}
void RSRenderPathAnimationTest::TearDownTestCase() {}
void RSRenderPathAnimationTest::SetUp() {}
void RSRenderPathAnimationTest::TearDown() {}

/**
 * @tc.name: GetInterpolator001
 * @tc.desc: Verify the GetInterpolator
 * @tc.type:FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, GetInterpolator001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest GetInterpolator001 start";

    auto property = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_DEFAULT_VALUE);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_START_VALUE);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_END_VALUE);
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto renderPathAnimation = std::make_shared<RSRenderPathAnimation>(ANIMATION_ID, PROPERTY_ID,
        property, property1, property2, 1.0f, path);
 
    EXPECT_TRUE(renderPathAnimation != nullptr);
    auto interpolator = std::make_shared<RSStepsInterpolator>(0);
    renderPathAnimation->SetInterpolator(interpolator);
    EXPECT_TRUE(renderPathAnimation->GetInterpolator() != nullptr);

    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest GetInterpolator001 end";
}

/**
 * @tc.name: GetRotationMode001
 * @tc.desc: Verify the GetRotationMode
 * @tc.type:FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, GetRotationMode001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest GetInterpolator001 start";

    auto property = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_DEFAULT_VALUE);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_START_VALUE);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_END_VALUE);
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto renderPathAnimation = std::make_shared<RSRenderPathAnimation>(ANIMATION_ID, PROPERTY_ID,
        property, property1, property2, 1.0f, path);
 
    EXPECT_TRUE(renderPathAnimation != nullptr);
    auto renderNode = std::make_shared<RSCanvasRenderNode>(ANIMATION_ID);
    renderPathAnimation->Attach(renderNode.get());
    renderPathAnimation->Start();
    EXPECT_TRUE(renderPathAnimation->IsRunning());
    renderPathAnimation->SetRotationMode(RotationMode::ROTATE_AUTO);
    EXPECT_TRUE(renderPathAnimation->GetRotationMode() == RotationMode::ROTATE_NONE);

    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest GetRotationMode001 end";
}

/**
 * @tc.name: GetRotationMode002
 * @tc.desc: Verify the GetRotationMode
 * @tc.type:FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, GetRotationMode002, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest GetInterpolator001 start";

    auto property = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(PATH_ANIMATION_DEFAULT_4F_VALUE);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(PATH_ANIMATION_START_4F_VALUE);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(PATH_ANIMATION_END_4F_VALUE);
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto renderPathAnimation = std::make_shared<RSRenderPathAnimation>(ANIMATION_ID, PROPERTY_ID,
        property, property1, property2, 1.0f, path);
    renderPathAnimation->SetRotationMode((RotationMode)errorRotationMode);
 
    EXPECT_TRUE(renderPathAnimation != nullptr);
    auto renderNode = std::make_shared<RSCanvasRenderNode>(ANIMATION_ID);
    renderPathAnimation->Attach(renderNode.get());
    renderPathAnimation->Start();
    EXPECT_TRUE(renderPathAnimation->IsRunning());
    EXPECT_TRUE(renderPathAnimation->GetRotationMode() == (RotationMode)errorRotationMode);

    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest GetRotationMode002 end";
}

/**
 * @tc.name: SetBeginFraction001
 * @tc.desc: Verify the SetBeginFraction
 * @tc.type:FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, SetBeginFraction001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest SetBeginFraction001 start";

    auto property = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_DEFAULT_VALUE);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_START_VALUE);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_END_VALUE);
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto renderPathAnimation = std::make_shared<RSRenderPathAnimation>(ANIMATION_ID, PROPERTY_ID,
        property, property1, property2, 1.0f, path);
 
    EXPECT_TRUE(renderPathAnimation != nullptr);
    renderPathAnimation->SetBeginFraction(-1.0f);
    EXPECT_TRUE(renderPathAnimation->GetBeginFraction() != -1.0f);
    renderPathAnimation->SetBeginFraction(2.0f);
    EXPECT_TRUE(renderPathAnimation->GetBeginFraction() != 2.0f);
    auto renderNode = std::make_shared<RSCanvasRenderNode>(ANIMATION_ID);
    renderPathAnimation->Attach(renderNode.get());
    renderPathAnimation->Start();
    EXPECT_TRUE(renderPathAnimation->IsRunning());
    renderPathAnimation->SetBeginFraction(1.0f);
    EXPECT_TRUE(renderPathAnimation->GetBeginFraction() != 1.0f);

    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest SetBeginFraction001 end";
}

/**
 * @tc.name: SetEndFraction001
 * @tc.desc: Verify the SetEndFraction
 * @tc.type:FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, SetEndFraction001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest SetEndFraction001 start";

    auto property = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_DEFAULT_VALUE);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_START_VALUE);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_END_VALUE);
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto renderPathAnimation = std::make_shared<RSRenderPathAnimation>(ANIMATION_ID, PROPERTY_ID,
        property, property1, property2, 1.0f, path);
 
    EXPECT_TRUE(renderPathAnimation != nullptr);
    renderPathAnimation->SetEndFraction(-1.0f);
    EXPECT_TRUE(renderPathAnimation->GetEndFraction() != -1.0f);
    renderPathAnimation->SetEndFraction(2.0f);
    EXPECT_TRUE(renderPathAnimation->GetEndFraction() != 2.0f);
    auto renderNode = std::make_shared<RSCanvasRenderNode>(ANIMATION_ID);
    renderPathAnimation->Attach(renderNode.get());
    renderPathAnimation->Start();
    EXPECT_TRUE(renderPathAnimation->IsRunning());
    renderPathAnimation->SetEndFraction(0.0f);
    EXPECT_TRUE(renderPathAnimation->GetEndFraction() != 0.0f);

    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest SetEndFraction001 end";
}

/**
 * @tc.name: SetBeginFractionGreaterThanEnd001
 * @tc.desc: Verify SetBeginFraction rejects fraction > endFraction_
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, SetBeginFractionGreaterThanEnd001, TestSize.Level1)
{
    auto property = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_DEFAULT_VALUE);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_START_VALUE);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_END_VALUE);
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto renderPathAnimation = std::make_shared<RSRenderPathAnimation>(ANIMATION_ID, PROPERTY_ID,
        property, property1, property2, 1.0f, path);
    renderPathAnimation->endFraction_ = 0.5f;
    float before = renderPathAnimation->GetBeginFraction();
    renderPathAnimation->SetBeginFraction(0.7f);
    EXPECT_FLOAT_EQ(renderPathAnimation->GetBeginFraction(), before);
}

/**
 * @tc.name: SetEndFractionLessThanBegin001
 * @tc.desc: Verify SetEndFraction rejects fraction < beginFraction_
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, SetEndFractionLessThanBegin001, TestSize.Level1)
{
    auto property = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_DEFAULT_VALUE);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_START_VALUE);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_END_VALUE);
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto renderPathAnimation = std::make_shared<RSRenderPathAnimation>(ANIMATION_ID, PROPERTY_ID,
        property, property1, property2, 1.0f, path);
    renderPathAnimation->beginFraction_ = 0.5f;
    float before = renderPathAnimation->GetEndFraction();
    renderPathAnimation->SetEndFraction(0.3f);
    EXPECT_FLOAT_EQ(renderPathAnimation->GetEndFraction(), before);
}

/**
 * @tc.name: SetPathNeedAddOrigin001
 * @tc.desc: Verify the SetPathNeedAddOrigin
 * @tc.type:FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, SetPathNeedAddOrigin001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest SetPathNeedAddOrigin001 start";

    auto property = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_DEFAULT_VALUE);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_START_VALUE);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_END_VALUE);
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto renderPathAnimation = std::make_shared<RSRenderPathAnimation>(ANIMATION_ID, PROPERTY_ID,
        property, property1, property2, 1.0f, path);
 
    EXPECT_TRUE(renderPathAnimation != nullptr);
    auto renderNode = std::make_shared<RSCanvasRenderNode>(ANIMATION_ID);
    renderPathAnimation->Attach(renderNode.get());
    renderPathAnimation->Start();
    EXPECT_TRUE(renderPathAnimation->IsRunning());
    renderPathAnimation->SetPathNeedAddOrigin(true);

    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest SetPathNeedAddOrigin001 end";
}

/**
 * @tc.name: Marshalling001
 * @tc.desc: Verify the Marshalling
 * @tc.type:FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, Marshalling001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest Marshalling001 start";

    auto property = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_DEFAULT_VALUE,
        PROPERTY_ID);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_START_VALUE,
        PROPERTY_ID);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_END_VALUE,
        PROPERTY_ID);
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto renderPathAnimation = std::make_shared<RSRenderPathAnimation>(ANIMATION_ID, PROPERTY_ID,
        property, property1, property2, 1.0f, path);
    EXPECT_TRUE(renderPathAnimation != nullptr);
    Parcel parcel;
    auto result = renderPathAnimation->Marshalling(parcel);
    EXPECT_TRUE(result == true);
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest Marshalling001 end";
}

/**
 * @tc.name: Unmarshalling001
 * @tc.desc: Verify the Unmarshalling
 * @tc.type:FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, Unmarshalling001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest Unmarshalling001 start";

    auto property = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_DEFAULT_VALUE,
        PROPERTY_ID);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_START_VALUE,
        PROPERTY_ID);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_END_VALUE,
        PROPERTY_ID);
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto renderPathAnimation = std::make_shared<RSRenderPathAnimation>(ANIMATION_ID, PROPERTY_ID,
        property, property1, property2, 1.0f, path);
    EXPECT_TRUE(renderPathAnimation != nullptr);
    Parcel parcel;
    auto renderAnimation = RSRenderPathAnimation::Unmarshalling(parcel);
    EXPECT_TRUE(renderAnimation == nullptr);
    renderPathAnimation->Marshalling(parcel);
    renderAnimation = RSRenderPathAnimation::Unmarshalling(parcel);
    EXPECT_TRUE(renderAnimation != nullptr);
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest Unmarshalling001 end";
}

/**
 * @tc.name: OnAnimate001
 * @tc.desc: Verify the OnAnimate
 * @tc.type:FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, OnAnimate001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnAnimate001 start";

    auto property = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_DEFAULT_VALUE,
        PROPERTY_ID);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_START_VALUE,
        PROPERTY_ID);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_END_VALUE,
        PROPERTY_ID);
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto renderPathAnimation = std::make_shared<RSRenderPathAnimationMock>(ANIMATION_ID, PROPERTY_ID,
        property, property1, property2, 1.0f, path);
    EXPECT_TRUE(renderPathAnimation != nullptr);
    renderPathAnimation->OnAnimate(1.0f);
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnAnimate001 end";
}

/**
 * @tc.name: OnAnimate002
 * @tc.desc: Verify the OnAnimate
 * @tc.type:FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, OnAnimate002, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnAnimate002 start";

    auto property = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(PATH_ANIMATION_DEFAULT_4F_VALUE,
        PROPERTY_ID);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(PATH_ANIMATION_START_4F_VALUE,
        PROPERTY_ID);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(PATH_ANIMATION_END_4F_VALUE,
        PROPERTY_ID);
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto renderPathAnimation = std::make_shared<RSRenderPathAnimationMock>(ANIMATION_ID, PROPERTY_ID,
        property, property1, property2, 1.0f, path);
    EXPECT_TRUE(renderPathAnimation != nullptr);
    renderPathAnimation->SetIsNeedPath(false);
    renderPathAnimation->AttachRenderProperty(property);
    renderPathAnimation->OnAnimate(1.0f);
    renderPathAnimation->InitValueEstimator();
    renderPathAnimation->OnAnimate(1.0f);
    renderPathAnimation->SetIsNeedPath(true);
    renderPathAnimation->OnAnimate(1.0f);
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnAnimate002 end";
}

/**
 * @tc.name: OnAnimate003
 * @tc.desc: Verify the OnAnimate
 * @tc.type:FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, OnAnimate003, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnAnimate003 start";

    auto property = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(PATH_ANIMATION_DEFAULT_4F_VALUE,
        PROPERTY_ID);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(PATH_ANIMATION_START_4F_VALUE,
        PROPERTY_ID);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(PATH_ANIMATION_END_4F_VALUE,
        PROPERTY_ID);
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto renderPathAnimation = std::make_shared<RSRenderPathAnimationMock>(ANIMATION_ID, PROPERTY_ID,
        property, property1, property2, 1.0f, path);
    EXPECT_TRUE(renderPathAnimation != nullptr);
    renderPathAnimation->AttachRenderProperty(property);
    renderPathAnimation->InitValueEstimator();
    renderPathAnimation->SetIsNeedPath(true);
    auto renderNode = std::make_shared<RSCanvasRenderNode>(ANIMATION_ID);
    renderPathAnimation->Attach(renderNode.get());
    renderPathAnimation->SetRotationMode(RotationMode::ROTATE_AUTO);
    renderPathAnimation->OnAnimate(1.0f);
    renderPathAnimation->SetRotationMode(RotationMode::ROTATE_AUTO_REVERSE);
    renderPathAnimation->OnAnimate(1.0f);

    renderPathAnimation->valueEstimator_ = nullptr;
    renderPathAnimation->property_ = std::make_shared<RSRenderProperty<bool>>();
    renderPathAnimation->property_->CreateRSValueEstimator(RSValueEstimatorType::CURVE_VALUE_ESTIMATOR);
    EXPECT_FALSE(renderPathAnimation->valueEstimator_);
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnAnimate003 end";
}

/**
 * @tc.name: OnAnimate004
 * @tc.desc: Verify the OnAnimate
 * @tc.type:FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, OnAnimate004, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnAnimate004 start";
    auto property = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_DEFAULT_VALUE,
        PROPERTY_ID);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_START_VALUE,
        PROPERTY_ID);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_END_VALUE,
        PROPERTY_ID);
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto renderPathAnimation = std::make_shared<RSRenderPathAnimationMock>(ANIMATION_ID, PROPERTY_ID,
        property, property1, property2, 1.0f, path);
    EXPECT_TRUE(renderPathAnimation != nullptr);
    renderPathAnimation->SetRotationMode(RotationMode::ROTATE_NONE);
    renderPathAnimation->OnAnimate(1.0f);
    renderPathAnimation->SetRotationMode(RotationMode::ROTATE_AUTO_REVERSE);
    renderPathAnimation->OnAnimate(1.0f);
    renderPathAnimation->SetRotationMode((RotationMode)errorRotationMode);
    renderPathAnimation->OnAnimate(1.0f);
    auto path1 = nullptr;
    auto renderPathAnimation1 = std::make_shared<RSRenderPathAnimationMock>(ANIMATION_ID, PROPERTY_ID,
        property, property1, property2, 1.0f, path1);
    EXPECT_TRUE(renderPathAnimation1 != nullptr);
    renderPathAnimation1->OnAnimate(1.0f);
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnAnimate004 end";
}

/**
 * @tc.name: OnAnimate005
 * @tc.desc: Verify the OnAnimate
 * @tc.type:FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, OnAnimate005, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnAnimate005 start";
    auto property = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_DEFAULT_VALUE);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_START_VALUE);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_END_VALUE);
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto renderPathAnimation = std::make_shared<RSRenderPathAnimationMock>(ANIMATION_ID, PROPERTY_ID,
        property, property1, property2, 1.0f, path);
    EXPECT_TRUE(renderPathAnimation != nullptr);
    auto renderNode = std::make_shared<RSCanvasRenderNode>(ANIMATION_ID);
    renderPathAnimation->Attach(renderNode.get());
    renderPathAnimation->SetRotationMode(RotationMode::ROTATE_AUTO);
    renderPathAnimation->OnAnimate(1.0f);
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnAnimate005 end";
}

/**
 * @tc.name: OnAnimate006
 * @tc.desc: Verify the OnAnimate
 * @tc.type:FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, OnAnimate006, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnAnimate006 start";
    auto property = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_DEFAULT_VALUE);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_START_VALUE);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_END_VALUE);
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto renderPathAnimation = std::make_shared<RSRenderPathAnimationMock>(ANIMATION_ID, PROPERTY_ID,
        property, property1, property2, 1.0f, path);
    EXPECT_TRUE(renderPathAnimation != nullptr);
    renderPathAnimation->OnAnimate(1.0f);
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnAnimate006 end";
}

/**
 * @tc.name: OnDetach001
 * @tc.desc: Verify the OnDetach
 * @tc.type:FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, OnDetach001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnDetach001 start";

    auto property = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_DEFAULT_VALUE,
        PROPERTY_ID);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_START_VALUE,
        PROPERTY_ID);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_END_VALUE,
        PROPERTY_ID);
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto renderPathAnimation = std::make_shared<RSRenderPathAnimationMock>(ANIMATION_ID, PROPERTY_ID,
        property, property1, property2, 1.0f, path);
    EXPECT_TRUE(renderPathAnimation != nullptr);
    renderPathAnimation->OnDetach();
    auto renderNode = std::make_shared<RSCanvasRenderNode>(ANIMATION_ID);
    renderPathAnimation->Attach(renderNode.get());
    renderPathAnimation->OnDetach();
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnDetach001 end";
}

/**
 * @tc.name: OnRemoveOnCompletion001
 * @tc.desc: Verify the OnRemoveOnCompletion
 * @tc.type:FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, OnRemoveOnCompletion001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnRemoveOnCompletion001 start";

    auto property = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_DEFAULT_VALUE,
        PROPERTY_ID);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_START_VALUE,
        PROPERTY_ID);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_END_VALUE,
        PROPERTY_ID);
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto renderPathAnimation = std::make_shared<RSRenderPathAnimationMock>(ANIMATION_ID, PROPERTY_ID,
        property, property1, property2, 1.0f, path);
    EXPECT_TRUE(renderPathAnimation != nullptr);
    renderPathAnimation->OnRemoveOnCompletion();
    auto renderNode = std::make_shared<RSCanvasRenderNode>(ANIMATION_ID);
    renderPathAnimation->Attach(renderNode.get());
    renderPathAnimation->OnRemoveOnCompletion();
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnRemoveOnCompletion001 end";
}

/**
 * @tc.name: OnAttach002
 * @tc.desc: Verify OnAttach with non-null animationManager
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, OnAttach002, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnAttach002 start";
    auto property = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_DEFAULT_VALUE,
        PROPERTY_ID);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_START_VALUE,
        PROPERTY_ID);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_END_VALUE,
        PROPERTY_ID);
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto renderPathAnimation = std::make_shared<RSRenderPathAnimationMock>(ANIMATION_ID, PROPERTY_ID,
        property, property1, property2, 1.0f, path);
    EXPECT_TRUE(renderPathAnimation != nullptr);
    auto renderNode = std::make_shared<RSCanvasRenderNode>(ANIMATION_ID);
    renderPathAnimation->Attach(renderNode.get());
    // Make animationManager_ non-null by adding an animation
    renderNode->AddAnimation(renderPathAnimation);
    ASSERT_NE(renderNode->GetAnimationManager(), nullptr);
    renderPathAnimation->OnAttach();
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnAttach002 end";
}

/**
 * @tc.name: OnDetach002
 * @tc.desc: Verify OnDetach with non-null animationManager
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, OnDetach002, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnDetach002 start";
    auto property = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_DEFAULT_VALUE,
        PROPERTY_ID);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_START_VALUE,
        PROPERTY_ID);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_END_VALUE,
        PROPERTY_ID);
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto renderPathAnimation = std::make_shared<RSRenderPathAnimationMock>(ANIMATION_ID, PROPERTY_ID,
        property, property1, property2, 1.0f, path);
    EXPECT_TRUE(renderPathAnimation != nullptr);
    auto renderNode = std::make_shared<RSCanvasRenderNode>(ANIMATION_ID);
    renderPathAnimation->Attach(renderNode.get());
    // Make animationManager_ non-null and register path animation via OnAttach
    renderNode->AddAnimation(renderPathAnimation);
    ASSERT_NE(renderNode->GetAnimationManager(), nullptr);
    renderPathAnimation->OnAttach();
    // OnDetach with non-null animationManager: will unregister path animation
    renderPathAnimation->OnDetach();
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnDetach002 end";
}

/**
 * @tc.name: RebuildPropertyValue001
 * @tc.desc: Verify RebuildPropertyValue with null originValue
 * @tc.type:FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, RebuildPropertyValue001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest RebuildPropertyValue001 start";
    auto property = std::make_shared<RSRenderAnimatableProperty<float>>(0.0f);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<float>>(0.0f);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<float>>(1.0f);
    auto animationPath = RSPath::CreateRSPath(ANIMATION_PATH);
    auto renderPathAnimation = std::make_shared<RSRenderPathAnimationMock>(
        ANIMATION_ID, PROPERTY_ID, property, property1, property2, 0.f, animationPath);
    renderPathAnimation->SetInterpolator(std::make_shared<LinearInterpolator>());
    renderPathAnimation->RebuildPropertyValue(0.5f);
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest RebuildPropertyValue001 end";
}

/**
 * @tc.name: RebuildPropertyValue002
 * @tc.desc: Verify RebuildPropertyValue with null interpolator
 * @tc.type:FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, RebuildPropertyValue002, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest RebuildPropertyValue002 start";
    auto property = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(PATH_ANIMATION_DEFAULT_4F_VALUE,
        PROPERTY_ID);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(PATH_ANIMATION_START_4F_VALUE,
        PROPERTY_ID);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(PATH_ANIMATION_END_4F_VALUE,
        PROPERTY_ID);
    auto animationPath = RSPath::CreateRSPath(ANIMATION_PATH);
    auto renderPathAnimation = std::make_shared<RSRenderPathAnimationMock>(
        ANIMATION_ID, PROPERTY_ID, property, property1, property2, 0.f, animationPath);
    renderPathAnimation->property_ = property;
    renderPathAnimation->interpolator_ = nullptr;
    renderPathAnimation->RebuildPropertyValue(0.5f);
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest RebuildPropertyValue002 end";
}

/**
 * @tc.name: RebuildPropertyValue003
 * @tc.desc: Verify RebuildPropertyValue with null valueEstimator
 * @tc.type:FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, RebuildPropertyValue003, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest RebuildPropertyValue003 start";
    auto property = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(PATH_ANIMATION_DEFAULT_4F_VALUE,
        PROPERTY_ID);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(PATH_ANIMATION_START_4F_VALUE,
        PROPERTY_ID);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(PATH_ANIMATION_END_4F_VALUE,
        PROPERTY_ID);
    auto animationPath = RSPath::CreateRSPath(ANIMATION_PATH);
    auto renderPathAnimation = std::make_shared<RSRenderPathAnimationMock>(
        ANIMATION_ID, PROPERTY_ID, property, property1, property2, 0.f, animationPath);
    renderPathAnimation->property_ = property;
    renderPathAnimation->SetInterpolator(std::make_shared<LinearInterpolator>());
    renderPathAnimation->valueEstimator_ = nullptr;
    renderPathAnimation->RebuildPropertyValue(0.5f);
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest RebuildPropertyValue003 end";
}

/**
 * @tc.name: RebuildPropertyValue004
 * @tc.desc: Verify RebuildPropertyValue with non-VECTOR4F property type
 * @tc.type:FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, RebuildPropertyValue004, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest RebuildPropertyValue004 start";
    auto property = std::make_shared<RSRenderAnimatableProperty<float>>(0.0f);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<float>>(0.0f);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<float>>(1.0f);
    auto animationPath = RSPath::CreateRSPath(ANIMATION_PATH);
    auto renderPathAnimation = std::make_shared<RSRenderPathAnimationMock>(
        ANIMATION_ID, PROPERTY_ID, property, property1, property2, 0.f, animationPath);
    renderPathAnimation->SetInterpolator(std::make_shared<LinearInterpolator>());
    renderPathAnimation->property_ = property;
    renderPathAnimation->InitValueEstimator();
    renderPathAnimation->RebuildPropertyValue(0.5f);
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest RebuildPropertyValue004 end";
}

/**
 * @tc.name: RebuildPropertyValue005
 * @tc.desc: Verify RebuildPropertyValue with VECTOR4F property type and valid estimator
 * @tc.type:FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, RebuildPropertyValue005, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest RebuildPropertyValue005 start";
    auto property = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(PATH_ANIMATION_DEFAULT_4F_VALUE,
        PROPERTY_ID);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(PATH_ANIMATION_START_4F_VALUE,
        PROPERTY_ID);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(PATH_ANIMATION_END_4F_VALUE,
        PROPERTY_ID);
    auto animationPath = RSPath::CreateRSPath(ANIMATION_PATH);
    auto renderPathAnimation = std::make_shared<RSRenderPathAnimationMock>(
        ANIMATION_ID, PROPERTY_ID, property, property1, property2, 0.f, animationPath);
    renderPathAnimation->SetInterpolator(std::make_shared<LinearInterpolator>());
    renderPathAnimation->property_ = property;
    renderPathAnimation->InitValueEstimator();
    renderPathAnimation->RebuildPropertyValue(0.5f);
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest RebuildPropertyValue005 end";
}

/**
 * @tc.name: OnAnimate007
 * @tc.desc: Verify OnAnimate with non-VECTOR2F and non-VECTOR4F property type
 *           triggers the type guard and returns early
 * @tc.type:FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, OnAnimate007, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnAnimate007 start";
    auto property = std::make_shared<RSRenderAnimatableProperty<float>>(0.0f);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<float>>(0.0f);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<float>>(1.0f);
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto renderPathAnimation = std::make_shared<RSRenderPathAnimationMock>(ANIMATION_ID, PROPERTY_ID,
        property, property1, property2, 1.0f, path);
    EXPECT_TRUE(renderPathAnimation != nullptr);
    renderPathAnimation->SetIsNeedPath(true);
    renderPathAnimation->property_ = property;
    EXPECT_TRUE(property->GetPropertyType() != RSPropertyType::VECTOR2F);
    EXPECT_TRUE(property->GetPropertyType() != RSPropertyType::VECTOR4F);
    renderPathAnimation->OnAnimate(1.0f);
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnAnimate007 end";
}

/**
 * @tc.name: OnAnimateInterpolatorNull001
 * @tc.desc: Verify OnAnimate handles interpolator_ being nullptr in !isNeedPath_ branch
 * @tc.type:FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, OnAnimateInterpolatorNull001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnAnimateInterpolatorNull001 start";
    auto property = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(Vector4f(100.f, 100.f, 200.f, 300.f));
    auto startProperty = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(Vector4f(100.f, 100.f, 200.f, 300.f));
    auto endProperty = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(Vector4f(100.f, 100.f, 300.f, 300.f));
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto renderPathAnimation = std::make_shared<RSRenderPathAnimation>(
        ANIMATION_ID, PROPERTY_ID, property, startProperty, endProperty, 1.0f, path);
    renderPathAnimation->SetIsNeedPath(false);
    renderPathAnimation->property_ = property;
    renderPathAnimation->interpolator_ = nullptr;
    renderPathAnimation->valueEstimator_ = std::make_shared<RSCurveValueEstimator<Vector4f>>();
    renderPathAnimation->OnAnimate(0.5f);
    EXPECT_EQ(property->Get(), Vector4f(100.f, 100.f, 200.f, 300.f));
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnAnimateInterpolatorNull001 end";
}

/**
 * @tc.name: OnAnimateInterpolatorNull002
 * @tc.desc: Verify OnAnimate handles interpolator_ being nullptr in isNeedPath_ VECTOR4F branch
 * @tc.type:FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, OnAnimateInterpolatorNull002, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnAnimateInterpolatorNull002 start";
    auto property = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(Vector4f(100.f, 100.f, 200.f, 300.f));
    auto startProperty = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(Vector4f(100.f, 100.f, 200.f, 300.f));
    auto endProperty = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(Vector4f(100.f, 100.f, 300.f, 300.f));
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto renderPathAnimation = std::make_shared<RSRenderPathAnimation>(
        ANIMATION_ID, PROPERTY_ID, property, startProperty, endProperty, 1.0f, path);
    renderPathAnimation->SetIsNeedPath(true);
    renderPathAnimation->property_ = property;
    renderPathAnimation->interpolator_ = nullptr;
    renderPathAnimation->valueEstimator_ = std::make_shared<RSCurveValueEstimator<Vector4f>>();
    renderPathAnimation->OnAnimate(0.5f);
    EXPECT_EQ(property->Get(), Vector4f(100.f, 100.f, 200.f, 300.f));
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnAnimateInterpolatorNull002 end";
}

/**
 * @tc.name: OnAnimateValueEstimatorNull001
 * @tc.desc: Verify OnAnimate handles valueEstimator_ being nullptr in !isNeedPath_ branch
 * @tc.type:FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, OnAnimateValueEstimatorNull001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnAnimateValueEstimatorNull001 start";
    auto property = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(Vector4f(100.f, 100.f, 200.f, 300.f));
    auto startProperty = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(Vector4f(100.f, 100.f, 200.f, 300.f));
    auto endProperty = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(Vector4f(100.f, 100.f, 300.f, 300.f));
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto renderPathAnimation = std::make_shared<RSRenderPathAnimation>(
        ANIMATION_ID, PROPERTY_ID, property, startProperty, endProperty, 1.0f, path);
    renderPathAnimation->SetIsNeedPath(false);
    renderPathAnimation->property_ = property;
    renderPathAnimation->valueEstimator_ = nullptr;
    renderPathAnimation->interpolator_ = std::make_shared<LinearInterpolator>();
    renderPathAnimation->OnAnimate(0.5f);
    EXPECT_EQ(property->Get(), Vector4f(100.f, 100.f, 200.f, 300.f));
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnAnimateValueEstimatorNull001 end";
}

/**
 * @tc.name: OnAnimateBothNotNull001
 * @tc.desc: Verify OnAnimate proceeds normally when both valueEstimator_ and interpolator_ are valid
 * @tc.type:FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, OnAnimateBothNotNull001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnAnimateBothNotNull001 start";
    auto property = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(Vector4f(100.f, 100.f, 200.f, 300.f));
    auto startProperty = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(Vector4f(100.f, 100.f, 200.f, 300.f));
    auto endProperty = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(Vector4f(100.f, 100.f, 300.f, 300.f));
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto renderPathAnimation = std::make_shared<RSRenderPathAnimation>(
        ANIMATION_ID, PROPERTY_ID, property, startProperty, endProperty, 1.0f, path);
    renderPathAnimation->SetIsNeedPath(false);
    renderPathAnimation->property_ = property;
    auto estimator = std::make_shared<RSCurveValueEstimator<Vector4f>>();
    estimator->InitCurveAnimationValue(property, startProperty, endProperty, property);
    renderPathAnimation->valueEstimator_ = estimator;
    renderPathAnimation->interpolator_ = std::make_shared<LinearInterpolator>();
    renderPathAnimation->OnAnimate(0.5f);
    EXPECT_NE(property->Get(), Vector4f(100.f, 100.f, 200.f, 300.f));
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnAnimateBothNotNull001 end";
}

/**
 * @tc.name: OnAnimateVector4fEstimatorNull001
 * @tc.desc: Verify OnAnimate skips body when vector4fValueEstimator is nullptr in isNeedPath_ branch
 * @tc.type:FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, OnAnimateVector4fEstimatorNull001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnAnimateVector4fEstimatorNull001 start";
    auto property = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(Vector4f(100.f, 100.f, 200.f, 300.f));
    auto startProperty = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(Vector4f(100.f, 100.f, 200.f, 300.f));
    auto endProperty = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(Vector4f(100.f, 100.f, 300.f, 300.f));
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto renderPathAnimation = std::make_shared<RSRenderPathAnimation>(
        ANIMATION_ID, PROPERTY_ID, property, startProperty, endProperty, 1.0f, path);
    renderPathAnimation->SetIsNeedPath(true);
    renderPathAnimation->property_ = property;
    renderPathAnimation->valueEstimator_ = nullptr;
    renderPathAnimation->interpolator_ = std::make_shared<LinearInterpolator>();
    renderPathAnimation->OnAnimate(0.5f);
    EXPECT_EQ(property->Get(), Vector4f(100.f, 100.f, 200.f, 300.f));
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnAnimateVector4fEstimatorNull001 end";
}

/**
 * @tc.name: OnAnimateIsNeedPathBothNotNull001
 * @tc.desc: Verify OnAnimate proceeds normally when both vector4fValueEstimator and interpolator_ are valid
 * @tc.type:FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, OnAnimateIsNeedPathBothNotNull001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnAnimateIsNeedPathBothNotNull001 start";
    auto property = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(Vector4f(100.f, 100.f, 200.f, 300.f));
    auto startProperty = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(Vector4f(100.f, 100.f, 200.f, 300.f));
    auto endProperty = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(Vector4f(100.f, 100.f, 300.f, 300.f));
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto renderPathAnimation = std::make_shared<RSRenderPathAnimation>(
        ANIMATION_ID, PROPERTY_ID, property, startProperty, endProperty, 1.0f, path);
    renderPathAnimation->SetIsNeedPath(true);
    renderPathAnimation->property_ = property;
    auto estimator = std::make_shared<RSCurveValueEstimator<Vector4f>>();
    estimator->InitCurveAnimationValue(property, startProperty, endProperty, property);
    renderPathAnimation->valueEstimator_ = estimator;
    renderPathAnimation->interpolator_ = std::make_shared<LinearInterpolator>();
    renderPathAnimation->OnAnimate(0.5f);
    EXPECT_NE(property->Get(), Vector4f(100.f, 100.f, 200.f, 300.f));
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnAnimateIsNeedPathBothNotNull001 end";
}

/**
 * @tc.name: OnAnimateEstimatorTypeMismatch001
 * @tc.desc: Verify OnAnimate returns false when valueEstimator type is not CURVE_VALUE_ESTIMATOR
 * @tc.type:FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, OnAnimateEstimatorTypeMismatch001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnAnimateEstimatorTypeMismatch001 start";
    auto property = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(Vector4f(100.f, 100.f, 200.f, 300.f));
    auto startProperty = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(Vector4f(0.f, 0.f, 0.f, 0.f));
    auto endProperty = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(Vector4f(500.f, 500.f, 500.f, 500.f));
    auto path = RSPath::CreateRSPath("M0 0 L500 500");

    auto renderPathAnimation = std::make_shared<RSRenderPathAnimation>(
        ANIMATION_ID, PROPERTY_ID, property, startProperty, endProperty, 1.0f, path);
    renderPathAnimation->SetIsNeedPath(true);
    renderPathAnimation->property_ = property;
    auto keyframeEstimator = std::make_shared<RSKeyframeValueEstimator<Vector4f>>();
    renderPathAnimation->valueEstimator_ = keyframeEstimator;
    renderPathAnimation->interpolator_ = std::make_shared<LinearInterpolator>();
    EXPECT_FALSE(renderPathAnimation->OnAnimate(0.5f));
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest OnAnimateEstimatorTypeMismatch001 end";
}

/**
 * @tc.name: GetType001
 * @tc.desc: Verify GetType returns PATH_ANIMATION
 * @tc.type:FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, GetType001, TestSize.Level1)
{
    auto property = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(Vector4f(0.f));
    auto startProperty = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(Vector4f(0.f));
    auto endProperty = std::make_shared<RSRenderAnimatableProperty<Vector4f>>(Vector4f(1.f));
    auto path = RSPath::CreateRSPath("M0 0 L500 500");
    auto renderPathAnimation = std::make_shared<RSRenderPathAnimation>(
        ANIMATION_ID, PROPERTY_ID, property, startProperty, endProperty, 1.0f, path);
    EXPECT_EQ(renderPathAnimation->GetType(), RSRenderAnimationType::PATH_ANIMATION);
}

/**
 * @tc.name: ParseParamNullCheck001
 * @tc.desc: Verify ParseParam returns false when startValue_ is null (INVALID property type)
 * @tc.type:FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, ParseParamNullCheck001, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest ParseParamNullCheck001 start";

    Parcel parcel;
    EXPECT_TRUE(parcel.WriteUint64(ANIMATION_ID));
    EXPECT_TRUE(parcel.WriteInt32(300));
    EXPECT_TRUE(parcel.WriteInt32(0));
    EXPECT_TRUE(parcel.WriteFloat(1.0f));
    EXPECT_TRUE(parcel.WriteInt32(0));
    EXPECT_TRUE(parcel.WriteBool(false));
    EXPECT_TRUE(parcel.WriteBool(false));
    EXPECT_TRUE(parcel.WriteInt32(0));
    EXPECT_TRUE(parcel.WriteBool(false));
    EXPECT_TRUE(parcel.WriteInt32(0));
    EXPECT_TRUE(parcel.WriteInt32(0));
    EXPECT_TRUE(parcel.WriteInt32(0));
    EXPECT_TRUE(parcel.WriteInt32(0));
    EXPECT_TRUE(parcel.WriteUint64(0));
    EXPECT_TRUE(parcel.WriteUint64(PROPERTY_ID));
    bool isAdditive = false;
    EXPECT_TRUE(RSMarshallingHelper::Marshalling(parcel, isAdditive));
    RSPropertyType invalidType = RSPropertyType::INVALID;
    EXPECT_TRUE(RSMarshallingHelper::Marshalling(parcel, invalidType));

    auto animation = std::make_shared<RSRenderPathAnimation>();
    EXPECT_FALSE(animation->ParseParam(parcel));
    EXPECT_EQ(animation->startValue_, nullptr);

    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest ParseParamNullCheck001 end";
}

/**
 * @tc.name: ParseParamNullCheck002
 * @tc.desc: Verify ParseParam returns false when endValue_ is null (INVALID property type)
 * @tc.type:FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, ParseParamNullCheck002, TestSize.Level1)
{
    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest ParseParamNullCheck002 start";
    auto property = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(
        PATH_ANIMATION_DEFAULT_VALUE, PROPERTY_ID);
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto interpolator = std::make_shared<LinearInterpolator>();
    auto anim = std::make_shared<RSRenderPathAnimation>(
        ANIMATION_ID, PROPERTY_ID, property, property, property, 0.0f, path);
    anim->SetInterpolator(interpolator);
    anim->animationPath_ = path;

    // Marshal only up to startValue_ (no endValue_) to cause endValue_ unmarshalling failure
    Parcel parcel;
    EXPECT_TRUE(anim->RSRenderPropertyAnimation::Marshalling(parcel));
    EXPECT_TRUE(parcel.WriteFloat(anim->originRotation_));
    EXPECT_TRUE(parcel.WriteFloat(anim->beginFraction_));
    EXPECT_TRUE(parcel.WriteFloat(anim->endFraction_));
    EXPECT_TRUE(RSMarshallingHelper::Marshalling(parcel, anim->animationPath_));
    EXPECT_TRUE(parcel.WriteInt32(static_cast<int32_t>(anim->rotationMode_)));
    EXPECT_TRUE(parcel.WriteBool(anim->isNeedPath_));
    EXPECT_TRUE(parcel.WriteBool(anim->needAddOrigin_));
    EXPECT_TRUE(interpolator->Marshalling(parcel));
    EXPECT_TRUE(RSMarshallingHelper::Marshalling(parcel, anim->startValue_));

    auto animation = std::make_shared<RSRenderPathAnimation>();
    // Ensure unmarshalling funcs are registered (may be empty in minimal test environment)
    if (RSRenderPropertyBase::UnmarshallingFuncs_.empty()) {
        uint16_t key = static_cast<uint16_t>(true) << 8 | static_cast<uint16_t>(RSPropertyType::VECTOR2F);
        RSRenderPropertyBase::UnmarshallingFuncs_[key] =
            &RSRenderAnimatableProperty<Vector2f>::OnUnmarshalling;
    }
    EXPECT_FALSE(animation->ParseParam(parcel));
    EXPECT_EQ(animation->endValue_, nullptr);
    EXPECT_NE(animation->startValue_, nullptr);

    GTEST_LOG_(INFO) << "RSRenderPathAnimationTest ParseParamNullCheck002 end";
}

/**
 * @tc.name: SetBeginFractionNaN001
 * @tc.desc: Verify SetBeginFraction rejects NaN and infinity without fraction change
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, SetBeginFractionNaN001, TestSize.Level1)
{
    auto property = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_DEFAULT_VALUE);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_START_VALUE);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_END_VALUE);
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto renderPathAnimation = std::make_shared<RSRenderPathAnimation>(ANIMATION_ID, PROPERTY_ID,
        property, property1, property2, 1.0f, path);
    float before = renderPathAnimation->GetBeginFraction();
    renderPathAnimation->SetBeginFraction(std::numeric_limits<float>::quiet_NaN());
    EXPECT_FLOAT_EQ(renderPathAnimation->GetBeginFraction(), before);
    renderPathAnimation->SetBeginFraction(std::numeric_limits<float>::infinity());
    EXPECT_FLOAT_EQ(renderPathAnimation->GetBeginFraction(), before);
}

/**
 * @tc.name: SetEndFractionNaN001
 * @tc.desc: Verify SetEndFraction rejects NaN and infinity without fraction change
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, SetEndFractionNaN001, TestSize.Level1)
{
    auto property = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_DEFAULT_VALUE);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_START_VALUE);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_END_VALUE);
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto renderPathAnimation = std::make_shared<RSRenderPathAnimation>(ANIMATION_ID, PROPERTY_ID,
        property, property1, property2, 1.0f, path);
    float before = renderPathAnimation->GetEndFraction();
    renderPathAnimation->SetEndFraction(std::numeric_limits<float>::quiet_NaN());
    EXPECT_FLOAT_EQ(renderPathAnimation->GetEndFraction(), before);
    renderPathAnimation->SetEndFraction(std::numeric_limits<float>::infinity());
    EXPECT_FLOAT_EQ(renderPathAnimation->GetEndFraction(), before);
}

/**
 * @tc.name: ParseParamNaNFraction001
 * @tc.desc: Verify ParseParam rejects NaN beginFraction in marshalled data
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, ParseParamNaNFraction001, TestSize.Level1)
{
    auto property = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_DEFAULT_VALUE);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_START_VALUE);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_END_VALUE);
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto anim = std::make_shared<RSRenderPathAnimation>(ANIMATION_ID, PROPERTY_ID,
        property, property1, property2, 1.0f, path);

    constexpr float uniqueFraction = 0.12345f;
    anim->beginFraction_ = uniqueFraction;

    Parcel parcel;
    ASSERT_TRUE(anim->Marshalling(parcel));

    const uint8_t* rawData = reinterpret_cast<const uint8_t*>(parcel.GetData());
    size_t dataSize = static_cast<size_t>(parcel.GetDataSize());
    uint8_t needle[4];
    std::copy(reinterpret_cast<const uint8_t*>(&uniqueFraction),
        reinterpret_cast<const uint8_t*>(&uniqueFraction) + sizeof(float), needle);

    bool found = false;
    for (size_t i = 0; i + sizeof(float) <= dataSize; i++) {
        if (memcmp(rawData + i, needle, sizeof(float)) == 0) {
            float nanVal = std::numeric_limits<float>::quiet_NaN();
            std::copy(reinterpret_cast<const uint8_t*>(&nanVal),
                reinterpret_cast<const uint8_t*>(&nanVal) + sizeof(float),
                const_cast<uint8_t*>(rawData + i));
            found = true;
            break;
        }
    }
    ASSERT_TRUE(found);

    parcel.RewindRead(0);
    auto parsed = std::make_shared<RSRenderPathAnimation>();
    EXPECT_FALSE(parsed->ParseParam(parcel));
}

/**
 * @tc.name: ParseParamInvalidFraction001
 * @tc.desc: Verify ParseParam rejects beginFraction < FRACTION_MIN
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, ParseParamInvalidFraction001, TestSize.Level1)
{
    auto property = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_DEFAULT_VALUE);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_START_VALUE);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_END_VALUE);
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto anim = std::make_shared<RSRenderPathAnimation>(ANIMATION_ID, PROPERTY_ID,
        property, property1, property2, 1.0f, path);

    constexpr float uniqueBegin = 0.23456f;
    constexpr float uniqueEnd = 0.87654f;
    anim->beginFraction_ = uniqueBegin;
    anim->endFraction_ = uniqueEnd;

    Parcel parcel;
    ASSERT_TRUE(anim->Marshalling(parcel));
    const uint8_t* rawData = reinterpret_cast<const uint8_t*>(parcel.GetData());
    size_t dataSize = static_cast<size_t>(parcel.GetDataSize());
    uint8_t needle[4];
    std::copy(reinterpret_cast<const uint8_t*>(&uniqueBegin),
        reinterpret_cast<const uint8_t*>(&uniqueBegin) + sizeof(float), needle);
    bool found = false;
    for (size_t i = 0; i + sizeof(float) <= dataSize; i++) {
        if (memcmp(rawData + i, needle, sizeof(float)) == 0) {
            float invalid = -0.1f;
            std::copy(reinterpret_cast<const uint8_t*>(&invalid),
                reinterpret_cast<const uint8_t*>(&invalid) + sizeof(float),
                const_cast<uint8_t*>(rawData + i));
            found = true;
            break;
        }
    }
    ASSERT_TRUE(found);
    parcel.RewindRead(0);
    auto parsed = std::make_shared<RSRenderPathAnimation>();
    EXPECT_FALSE(parsed->ParseParam(parcel));
}

/**
 * @tc.name: ParseParamInvalidFraction002
 * @tc.desc: Verify ParseParam rejects endFraction > FRACTION_MAX
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, ParseParamInvalidFraction002, TestSize.Level1)
{
    auto property = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_DEFAULT_VALUE);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_START_VALUE);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_END_VALUE);
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto anim = std::make_shared<RSRenderPathAnimation>(ANIMATION_ID, PROPERTY_ID,
        property, property1, property2, 1.0f, path);

    constexpr float uniqueEnd = 0.87654f;
    anim->beginFraction_ = 0.23456f;
    anim->endFraction_ = uniqueEnd;

    Parcel parcel;
    ASSERT_TRUE(anim->Marshalling(parcel));
    const uint8_t* rawData = reinterpret_cast<const uint8_t*>(parcel.GetData());
    size_t dataSize = static_cast<size_t>(parcel.GetDataSize());
    uint8_t needle[4];
    std::copy(reinterpret_cast<const uint8_t*>(&uniqueEnd),
        reinterpret_cast<const uint8_t*>(&uniqueEnd) + sizeof(float), needle);
    bool found = false;
    for (size_t i = 0; i + sizeof(float) <= dataSize; i++) {
        if (memcmp(rawData + i, needle, sizeof(float)) == 0) {
            float invalid = 1.1f;
            std::copy(reinterpret_cast<const uint8_t*>(&invalid),
                reinterpret_cast<const uint8_t*>(&invalid) + sizeof(float),
                const_cast<uint8_t*>(rawData + i));
            found = true;
            break;
        }
    }
    ASSERT_TRUE(found);
    parcel.RewindRead(0);
    auto parsed = std::make_shared<RSRenderPathAnimation>();
    EXPECT_FALSE(parsed->ParseParam(parcel));
}

/**
 * @tc.name: ParseParamInvalidFraction003
 * @tc.desc: Verify ParseParam rejects beginFraction > endFraction
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, ParseParamInvalidFraction003, TestSize.Level1)
{
    auto property = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_DEFAULT_VALUE);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_START_VALUE);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_END_VALUE);
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto anim = std::make_shared<RSRenderPathAnimation>(ANIMATION_ID, PROPERTY_ID,
        property, property1, property2, 1.0f, path);

    constexpr float uniqueBegin = 0.23456f;
    constexpr float uniqueEnd = 0.87654f;
    anim->beginFraction_ = uniqueBegin;
    anim->endFraction_ = uniqueEnd;

    Parcel parcel;
    ASSERT_TRUE(anim->Marshalling(parcel));
    const uint8_t* rawData = reinterpret_cast<const uint8_t*>(parcel.GetData());
    size_t dataSize = static_cast<size_t>(parcel.GetDataSize());
    uint8_t beginNeedle[4], endNeedle[4];
    std::copy(reinterpret_cast<const uint8_t*>(&uniqueBegin),
        reinterpret_cast<const uint8_t*>(&uniqueBegin) + sizeof(float), beginNeedle);
    std::copy(reinterpret_cast<const uint8_t*>(&uniqueEnd),
        reinterpret_cast<const uint8_t*>(&uniqueEnd) + sizeof(float), endNeedle);
    size_t beginPos = SIZE_MAX;
    size_t endPos = SIZE_MAX;
    for (size_t i = 0; i + sizeof(float) <= dataSize; i++) {
        if (beginPos == SIZE_MAX && memcmp(rawData + i, beginNeedle, sizeof(float)) == 0) {
            beginPos = i;
        } else if (endPos == SIZE_MAX && memcmp(rawData + i, endNeedle, sizeof(float)) == 0) {
            endPos = i;
        }
    }
    ASSERT_NE(beginPos, SIZE_MAX);
    ASSERT_NE(endPos, SIZE_MAX);
    std::copy(reinterpret_cast<const uint8_t*>(&uniqueEnd),
        reinterpret_cast<const uint8_t*>(&uniqueEnd) + sizeof(float),
        const_cast<uint8_t*>(rawData + beginPos));
    std::copy(reinterpret_cast<const uint8_t*>(&uniqueBegin),
        reinterpret_cast<const uint8_t*>(&uniqueBegin) + sizeof(float),
        const_cast<uint8_t*>(rawData + endPos));
    parcel.RewindRead(0);
    auto parsed = std::make_shared<RSRenderPathAnimation>();
    EXPECT_FALSE(parsed->ParseParam(parcel));
}

/**
 * @tc.name: ParseParamEndFractionNaN001
 * @tc.desc: Verify ParseParam rejects when endFraction_ is NaN (but beginFraction_ is valid)
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, ParseParamEndFractionNaN001, TestSize.Level1)
{
    auto property = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_DEFAULT_VALUE);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_START_VALUE);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_END_VALUE);
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto anim = std::make_shared<RSRenderPathAnimation>(ANIMATION_ID, PROPERTY_ID,
        property, property1, property2, 1.0f, path);

    constexpr float uniqueBegin = 0.34567f;
    constexpr float uniqueEnd = 0.98765f;
    anim->beginFraction_ = uniqueBegin;
    anim->endFraction_ = uniqueEnd;

    Parcel parcel;
    ASSERT_TRUE(anim->Marshalling(parcel));
    const uint8_t* rawData = reinterpret_cast<const uint8_t*>(parcel.GetData());
    size_t dataSize = static_cast<size_t>(parcel.GetDataSize());
    uint8_t needle[4];
    auto endPtr = reinterpret_cast<const uint8_t*>(&uniqueEnd);
    std::copy(endPtr, endPtr + sizeof(float), needle);
    bool found = false;
    for (size_t i = 0; i + sizeof(float) <= dataSize; i++) {
        if (std::equal(rawData + i, rawData + i + sizeof(float), needle)) {
            float nanVal = std::numeric_limits<float>::quiet_NaN();
            auto nanPtr = reinterpret_cast<const uint8_t*>(&nanVal);
            std::copy(nanPtr, nanPtr + sizeof(float), const_cast<uint8_t*>(rawData + i));
            found = true;
            break;
        }
    }
    ASSERT_TRUE(found);
    parcel.RewindRead(0);
    auto parsed = std::make_shared<RSRenderPathAnimation>();
    EXPECT_FALSE(parsed->ParseParam(parcel));
}

/**
 * @tc.name: ParseParamNullCheck003
 * @tc.desc: Verify ParseParam reaches null check when startValue_/endValue_ are INVALID
 * @tc.type: FUNC
 */
HWTEST_F(RSRenderPathAnimationTest, ParseParamNullCheck003, TestSize.Level1)
{
    auto property = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_DEFAULT_VALUE);
    auto property1 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_START_VALUE);
    auto property2 = std::make_shared<RSRenderAnimatableProperty<Vector2f>>(PATH_ANIMATION_END_VALUE);
    auto path = RSPath::CreateRSPath(ANIMATION_PATH);
    auto anim = std::make_shared<RSRenderPathAnimation>(ANIMATION_ID, PROPERTY_ID,
        property, property1, property2, 1.0f, path);
    anim->SetInterpolator(std::make_shared<RSStepsInterpolator>(0));

    if (RSRenderPropertyBase::UnmarshallingFuncs_.empty()) {
        uint16_t key = static_cast<uint16_t>(true) << 8 | static_cast<uint16_t>(RSPropertyType::VECTOR2F);
        RSRenderPropertyBase::UnmarshallingFuncs_[key] =
            &RSRenderAnimatableProperty<Vector2f>::OnUnmarshalling;
    }

    anim->startValue_ = nullptr;
    anim->endValue_ = nullptr;
    Parcel parcel;
    ASSERT_TRUE(anim->Marshalling(parcel));
    parcel.RewindRead(0);
    auto parsed = std::make_shared<RSRenderPathAnimation>();
    EXPECT_FALSE(parsed->ParseParam(parcel));
    EXPECT_NE(parsed->originValue_, nullptr);
    EXPECT_EQ(parsed->startValue_, nullptr);
    EXPECT_EQ(parsed->endValue_, nullptr);
}

} // namespace Rosen
} // namespace OHOS
