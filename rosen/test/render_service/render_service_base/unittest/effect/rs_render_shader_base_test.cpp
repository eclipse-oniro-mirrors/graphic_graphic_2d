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

#include "effect/rs_render_shader_base.h"
#include "effect/rs_render_shape_base.h"
#include "feature/filter_cache_manager/rs_filter_skip_frame_controller.h"
#include "transaction/rs_marshalling_helper.h"
using namespace testing;
using namespace testing::ext;
namespace OHOS::Rosen {

class RSNGRenderShaderBaseTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};
void RSNGRenderShaderBaseTest::SetUpTestCase() {}
void RSNGRenderShaderBaseTest::TearDownTestCase() {}
void RSNGRenderShaderBaseTest::SetUp() {}
void RSNGRenderShaderBaseTest::TearDown()
{
    // The vsync refresh rate is process-global static state shared with the cache
    // interval conversion; always restore it so rate-sensitive tests stay isolated.
    RSFilterSkipFrameController::SetCurrentVsyncRefreshRate(0);
}

/**
 * @tc.name: Create001
 * @tc.desc: Verify that the Create method returns the correct instance for a registered type
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, Create001, TestSize.Level1)
{
    // Test three known filter types
    auto contour = RSNGRenderShaderBase::Create(RSNGEffectType::CONTOUR_DIAGONAL_FLOW_LIGHT);
    EXPECT_NE(contour, nullptr);

    auto dotMatrix = RSNGRenderShaderBase::Create(RSNGEffectType::DOT_MATRIX_SHADER);
    EXPECT_NE(dotMatrix, nullptr);

    auto ripple = RSNGRenderShaderBase::Create(RSNGEffectType::WAVY_RIPPLE_LIGHT);
    EXPECT_NE(ripple, nullptr);

    auto aurora = RSNGRenderShaderBase::Create(RSNGEffectType::AURORA_NOISE);
    EXPECT_NE(aurora, nullptr);

    auto lightCave = RSNGRenderShaderBase::Create(RSNGEffectType::LIGHT_CAVE);
    EXPECT_NE(lightCave, nullptr);

    auto harmoniumEffect = RSNGRenderShaderBase::Create(RSNGEffectType::HARMONIUM_EFFECT);
    EXPECT_NE(harmoniumEffect, nullptr);
}
/**
 * @tc.name: Create002
 * @tc.desc: Verify that the Create method returns nullptr for unknown types
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, Create002, TestSize.Level1)
{
    // Use an invalid enum value
    RSNGEffectType invalidType = static_cast<RSNGEffectType>(-1);
    auto shader = RSNGRenderShaderBase::Create(invalidType);
    EXPECT_EQ(shader, nullptr);
}

/**
 * @tc.name: GetShaderTypeString001
 * @tc.desc: Test GetEffectTypeString by valid type and unknown type
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, GetShaderTypeString001, TestSize.Level1)
{
    // Valid types
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::INVALID), "Invalid");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::CONTOUR_DIAGONAL_FLOW_LIGHT),
        "ContourDiagonalFlowLight");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::WAVY_RIPPLE_LIGHT), "WavyRippleLight");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::AURORA_NOISE), "AuroraNoise");
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::LIGHT_CAVE), "LightCave");
    // Unknown type
    RSNGEffectType unknownType = static_cast<RSNGEffectType>(999); // 999 is random value
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(unknownType), "UNKNOWN");
}

/**
 * @tc.name: Dump001
 * @tc.desc: Verify that the Dump method outputs the type name followed by a colon when there is no next effect.
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, Dump001, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::CONTOUR_DIAGONAL_FLOW_LIGHT);
    ASSERT_NE(shader, nullptr);

    std::string out;
    shader->Dump(out);

    // Should contain the type name followed by ":"
    std::string typeName = RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::CONTOUR_DIAGONAL_FLOW_LIGHT);
    EXPECT_NE(out.find(typeName + ":"), std::string::npos);
}

/**
 * @tc.name: Dump002
 * @tc.desc: Verify that the dump includes the separator and the next effect when there is a chain of effects.
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, Dump002, TestSize.Level1)
{
    auto head = RSNGRenderShaderBase::Create(RSNGEffectType::CONTOUR_DIAGONAL_FLOW_LIGHT);
    auto next = RSNGRenderShaderBase::Create(RSNGEffectType::WAVY_RIPPLE_LIGHT);
    ASSERT_NE(head, nullptr);
    ASSERT_NE(next, nullptr);

    head->nextEffect_ = next;

    std::string out;
    head->Dump(out);

    // Chained output should contain "," separator
    EXPECT_NE(out.find(","), std::string::npos);
    // And include the next effect's type name
    std::string nextName = RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::WAVY_RIPPLE_LIGHT);
    EXPECT_NE(out.find(nextName), std::string::npos);
}

/**
 * @tc.name: AppendToGEContainerTest
 * @tc.desc: Verify the AppendToGEContainer method
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, AppendToGEContainerTest, TestSize.Level1)
{
    std::shared_ptr<Drawing::GEVisualEffectContainer> nullContainer = nullptr;
    std::string name = "ge1";
    auto shader = std::make_shared<Drawing::GEVisualEffect>(name);
    RSNGRenderEffectHelper::AppendToGEContainer(nullContainer, shader);
    SUCCEED();

    auto container = std::make_shared<Drawing::GEVisualEffectContainer>();
    RSNGRenderEffectHelper::AppendToGEContainer(container, shader);

    EXPECT_EQ(container->filterVec_.size(), 1u);
    EXPECT_EQ(container->filterVec_[0], shader);
}

/**
 * @tc.name: Unmarshalling001
 * @tc.desc: Verify that the Unmarshalling method returns true and correctly generates a effect
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, Unmarshalling001, TestSize.Level1)
{
    auto original = RSNGRenderShaderBase::Create(RSNGEffectType::WAVY_RIPPLE_LIGHT);
    EXPECT_NE(original, nullptr);
    Parcel parcel;
    EXPECT_TRUE(original->Marshalling(parcel));
    std::shared_ptr<RSNGRenderShaderBase> val;
    bool result = RSNGRenderShaderBase::Unmarshalling(parcel, val);
    EXPECT_TRUE(result);
    EXPECT_NE(val, nullptr);
    EXPECT_EQ(val->GetType(), RSNGEffectType::WAVY_RIPPLE_LIGHT);
}

/**
 * @tc.name: Unmarshalling002
 * @tc.desc: Verify that the Unmarshalling method returns true and correctly links two effects
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, Unmarshalling002, TestSize.Level1)
{
    auto head = RSNGRenderShaderBase::Create(RSNGEffectType::CONTOUR_DIAGONAL_FLOW_LIGHT);
    auto next = RSNGRenderShaderBase::Create(RSNGEffectType::AURORA_NOISE);
    EXPECT_NE(head, nullptr);
    EXPECT_NE(next, nullptr);
    head->nextEffect_ = next;
    Parcel parcel;
    EXPECT_TRUE(head->Marshalling(parcel));
    std::shared_ptr<RSNGRenderShaderBase> val;
    bool result = RSNGRenderShaderBase::Unmarshalling(parcel, val);
    EXPECT_TRUE(result);
    // Verify head and next are correctly linked
    EXPECT_NE(val, nullptr);
    EXPECT_EQ(val->GetType(), RSNGEffectType::CONTOUR_DIAGONAL_FLOW_LIGHT);
    auto chained = val->nextEffect_;
    EXPECT_NE(chained, nullptr);
    EXPECT_EQ(chained->GetType(), RSNGEffectType::AURORA_NOISE);
}

/**
 * @tc.name: Unmarshalling003
 * @tc.desc: Test Unmarshalling with invalid type (Create returns nullptr)
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, Unmarshalling003, TestSize.Level1)
{
    Parcel noneParcel;
    RSMarshallingHelper::Marshalling(noneParcel,
        static_cast<RSNGEffectTypeUnderlying>(RSNGEffectType::NONE));
    std::shared_ptr<RSNGRenderShaderBase> noneShader;
    bool ret = RSNGRenderShaderBase::Unmarshalling(noneParcel, noneShader);
    EXPECT_FALSE(ret);
}

/**
 * @tc.name: Unmarshalling004
 * @tc.desc: Test Unmarshalling with valid type but insufficient property data
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, Unmarshalling004, TestSize.Level1)
{
    Parcel invalidDataParcel;
    RSMarshallingHelper::Marshalling(invalidDataParcel,
        static_cast<RSNGEffectTypeUnderlying>(RSNGEffectType::AURORA_NOISE));
    std::shared_ptr<RSNGRenderShaderBase> invalidDataShader;
    bool ret = RSNGRenderShaderBase::Unmarshalling(invalidDataParcel, invalidDataShader);
    EXPECT_FALSE(ret);
}

/**
 * @tc.name: SetRotationAngle
 * @tc.desc: test SetRotationAngle
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, SetRotationAngle001, TestSize.Level1)
{
    auto head = RSNGRenderShaderBase::Create(RSNGEffectType::BORDER_LIGHT);
    std::shared_ptr<RSNGRenderShaderBase> emptyHead = nullptr;
    const Vector3f rotationAngle = {1.0f, 0.0f, 0.0f};
    {
        RSNGRenderShaderHelper::SetRotationAngle(emptyHead, rotationAngle);
    }
    {
        head = RSNGRenderShaderBase::Create(RSNGEffectType::AURORA_NOISE);
        RSNGRenderShaderHelper::SetRotationAngle(head, rotationAngle);
    }
    {
        RSNGRenderShaderHelper::SetRotationAngle(emptyHead, rotationAngle);
    }
    {
        head = RSNGRenderShaderBase::Create(RSNGEffectType::BORDER_LIGHT);
        RSNGRenderShaderHelper::SetRotationAngle(head, rotationAngle);
        while (head) {
            if (head->GetType() == RSNGEffectType::BORDER_LIGHT) {
                auto borderLightShader = std::static_pointer_cast<RSNGRenderBorderLight>(head);
                auto val = borderLightShader->Getter<BorderLightRotationAngleRenderTag>();
                EXPECT_NE(val, nullptr);
                EXPECT_EQ(val->Get(), rotationAngle);
            }
            head = head->nextEffect_;
        }
    }
}

/**
 * @tc.name: SetCornerRadius
 * @tc.desc: test SetCornerRadius
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, SetCornerRadius001, TestSize.Level1)
{
    auto head = RSNGRenderShaderBase::Create(RSNGEffectType::BORDER_LIGHT);
    std::shared_ptr<RSNGRenderShaderBase> emptyHead = nullptr;
    const float cornerRadius = 1.0f;
    {
        RSNGRenderShaderHelper::SetCornerRadius(emptyHead, cornerRadius);
    }
    {
        head = RSNGRenderShaderBase::Create(RSNGEffectType::AURORA_NOISE);
        RSNGRenderShaderHelper::SetCornerRadius(head, cornerRadius);
    }
    {
        RSNGRenderShaderHelper::SetCornerRadius(emptyHead, cornerRadius);
    }
    {
        head = RSNGRenderShaderBase::Create(RSNGEffectType::BORDER_LIGHT);
        RSNGRenderShaderHelper::SetCornerRadius(head, cornerRadius);
        // float* val;
        while (head) {
            if (head->GetType() == RSNGEffectType::BORDER_LIGHT) {
                auto borderLightShader = std::static_pointer_cast<RSNGRenderBorderLight>(head);
                auto val = borderLightShader->Getter<BorderLightCornerRadiusRenderTag>();
                EXPECT_NE(val, nullptr);
                EXPECT_EQ(val->Get(), cornerRadius);
            }
            head = head->nextEffect_;
        }
    }
    {
        head = RSNGRenderShaderBase::Create(RSNGEffectType::HARMONIUM_EFFECT);
        RSNGRenderShaderHelper::SetCornerRadius(head, cornerRadius);
        while (head) {
            if (head->GetType() == RSNGEffectType::HARMONIUM_EFFECT) {
                auto borderLightShader = std::static_pointer_cast<RSNGRenderHarmoniumEffect>(head);
                auto val = borderLightShader->Getter<HarmoniumEffectCornerRadiusRenderTag>();
                EXPECT_NE(val, nullptr);
                EXPECT_EQ(val->Get(), cornerRadius);
            }
            head = head->nextEffect_;
        }
    }
}

/**
 * @tc.name: CalcRect001
 * @tc.desc: test CalcRect with null shader
 * @tc.type: FUNC
 * @tc.require: issue23101
 */
HWTEST_F(RSNGRenderShaderBaseTest, CalcRect001, TestSize.Level1)
{
    std::shared_ptr<RSNGRenderShaderBase> shader = nullptr;
    RectF bound(0.0f, 0.0f, 100.0f, 100.0f);
    RectF result = RSNGRenderShaderHelper::CalcRect(shader, bound);
    EXPECT_TRUE(result.IsEmpty());
}
/**
 * @tc.name: CalcRect002
 * @tc.desc: test CalcRect with non SDF_EDGE_LIGHT_EFFECT shader
 * @tc.type: FUNC
 * @tc.require: issue23101
 */
HWTEST_F(RSNGRenderShaderBaseTest, CalcRect002, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::AURORA_NOISE);
    ASSERT_NE(shader, nullptr);
    RectF bound(0.0f, 0.0f, 100.0f, 100.0f);
    RectF result = RSNGRenderShaderHelper::CalcRect(shader, bound);
    EXPECT_TRUE(result == bound);
}
/**
 * @tc.name: CalcRect003
 * @tc.desc: test CalcRect with SDF_EDGE_LIGHT_EFFECT, maxBorderWidth > outerBorderBloomWidth
 * @tc.type: FUNC
 * @tc.require: issue23101
 */
HWTEST_F(RSNGRenderShaderBaseTest, CalcRect003, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::SDF_EDGE_LIGHT_EFFECT);
    ASSERT_NE(shader, nullptr);
    auto sdfEdgeLightEffect = std::static_pointer_cast<RSNGRenderSDFEdgeLightEffect>(shader);
    constexpr float maxBorderWidth = 10.0f;
    constexpr float outerBorderBloomWidth = 5.0f;
    sdfEdgeLightEffect->Setter<SDFEdgeLightEffectMaxBorderWidthRenderTag>(maxBorderWidth,
        PropertyUpdateType::UPDATE_TYPE_ONLY_VALUE);
    sdfEdgeLightEffect->Setter<SDFEdgeLightEffectOuterBorderBloomWidthRenderTag>(outerBorderBloomWidth,
        PropertyUpdateType::UPDATE_TYPE_ONLY_VALUE);
    RectF bound(0.0f, 0.0f, 100.0f, 100.0f);
    RectF result = RSNGRenderShaderHelper::CalcRect(shader, bound);
    RectF expected(-maxBorderWidth, -maxBorderWidth,
        100.0f + maxBorderWidth * 2.0f, 100.0f + maxBorderWidth * 2.0f);
    EXPECT_TRUE(result == expected);
}
/**
 * @tc.name: CalcRect004
 * @tc.desc: test CalcRect with SDF_EDGE_LIGHT_EFFECT, maxBorderWidth < outerBorderBloomWidth
 * @tc.type: FUNC
 * @tc.require: issue23101
 */
HWTEST_F(RSNGRenderShaderBaseTest, CalcRect004, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::SDF_EDGE_LIGHT_EFFECT);
    ASSERT_NE(shader, nullptr);
    auto sdfEdgeLightEffect = std::static_pointer_cast<RSNGRenderSDFEdgeLightEffect>(shader);
    constexpr float maxBorderWidth = 5.0f;
    constexpr float outerBorderBloomWidth = 10.0f;
    sdfEdgeLightEffect->Setter<SDFEdgeLightEffectMaxBorderWidthRenderTag>(maxBorderWidth,
        PropertyUpdateType::UPDATE_TYPE_ONLY_VALUE);
    sdfEdgeLightEffect->Setter<SDFEdgeLightEffectOuterBorderBloomWidthRenderTag>(outerBorderBloomWidth,
        PropertyUpdateType::UPDATE_TYPE_ONLY_VALUE);
    RectF bound(0.0f, 0.0f, 100.0f, 100.0f);
    RectF result = RSNGRenderShaderHelper::CalcRect(shader, bound);
    RectF expected(-outerBorderBloomWidth, -outerBorderBloomWidth,
        100.0f + outerBorderBloomWidth * 2.0f, 100.0f + outerBorderBloomWidth * 2.0f);
    EXPECT_TRUE(result == expected);
}
/**
 * @tc.name: CalcRect005
 * @tc.desc: test CalcRect with chained shaders
 * @tc.type: FUNC
 * @tc.require: issue23101
 */
HWTEST_F(RSNGRenderShaderBaseTest, CalcRect005, TestSize.Level1)
{
    auto head = RSNGRenderShaderBase::Create(RSNGEffectType::AURORA_NOISE);
    auto next = RSNGRenderShaderBase::Create(RSNGEffectType::SDF_EDGE_LIGHT_EFFECT);
    ASSERT_NE(head, nullptr);
    ASSERT_NE(next, nullptr);
    head->nextEffect_ = next;
    auto sdfEdgeLightEffect = std::static_pointer_cast<RSNGRenderSDFEdgeLightEffect>(next);
    constexpr float maxBorderWidth = 8.0f;
    constexpr float outerBorderBloomWidth = 12.0f;
    sdfEdgeLightEffect->Setter<SDFEdgeLightEffectMaxBorderWidthRenderTag>(maxBorderWidth,
        PropertyUpdateType::UPDATE_TYPE_ONLY_VALUE);
    sdfEdgeLightEffect->Setter<SDFEdgeLightEffectOuterBorderBloomWidthRenderTag>(outerBorderBloomWidth,
        PropertyUpdateType::UPDATE_TYPE_ONLY_VALUE);
    RectF bound(0.0f, 0.0f, 100.0f, 100.0f);
    RectF result = RSNGRenderShaderHelper::CalcRect(head, bound);
    RectF expected(-outerBorderBloomWidth, -outerBorderBloomWidth,
        100.0f + outerBorderBloomWidth * 2.0f, 100.0f + outerBorderBloomWidth * 2.0f);
    EXPECT_TRUE(result == expected);
}
/**
 * @tc.name: CalcRect006
 * @tc.desc: test CalcRect with zero border widths
 * @tc.type: FUNC
 * @tc.require: issue23101
 */
HWTEST_F(RSNGRenderShaderBaseTest, CalcRect006, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::SDF_EDGE_LIGHT_EFFECT);
    ASSERT_NE(shader, nullptr);
    auto sdfEdgeLightEffect = std::static_pointer_cast<RSNGRenderSDFEdgeLightEffect>(shader);
    constexpr float maxBorderWidth = 0.0f;
    constexpr float outerBorderBloomWidth = 0.0f;
    sdfEdgeLightEffect->Setter<SDFEdgeLightEffectMaxBorderWidthRenderTag>(maxBorderWidth,
        PropertyUpdateType::UPDATE_TYPE_ONLY_VALUE);
    sdfEdgeLightEffect->Setter<SDFEdgeLightEffectOuterBorderBloomWidthRenderTag>(outerBorderBloomWidth,
        PropertyUpdateType::UPDATE_TYPE_ONLY_VALUE);
    RectF bound(0.0f, 0.0f, 100.0f, 100.0f);
    RectF result = RSNGRenderShaderHelper::CalcRect(shader, bound);
    EXPECT_TRUE(result == bound);
}

/**
 * @tc.name: CalcRect007
 * @tc.desc: test CalcRect with sdfShape, transformDrawRect differs from bound
 * @tc.type: FUNC
 * @tc.require: issue23101
 */
HWTEST_F(RSNGRenderShaderBaseTest, CalcRect007, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::SDF_EDGE_LIGHT_EFFECT);
    ASSERT_NE(shader, nullptr);
    auto sdfEdgeLightEffect = std::static_pointer_cast<RSNGRenderSDFEdgeLightEffect>(shader);
    constexpr float maxBorderWidth = 8.0f;
    constexpr float outerBorderBloomWidth = 12.0f;
    sdfEdgeLightEffect->Setter<SDFEdgeLightEffectMaxBorderWidthRenderTag>(maxBorderWidth,
        PropertyUpdateType::UPDATE_TYPE_ONLY_VALUE);
    sdfEdgeLightEffect->Setter<SDFEdgeLightEffectOuterBorderBloomWidthRenderTag>(outerBorderBloomWidth,
        PropertyUpdateType::UPDATE_TYPE_ONLY_VALUE);

    auto sdfShape = RSNGRenderShapeBase::Create(RSNGEffectType::SDF_RRECT_SHAPE);
    ASSERT_NE(sdfShape, nullptr);
    EXPECT_TRUE(sdfShape->GetTransformDrawRect().IsEmpty());
    sdfEdgeLightEffect->Setter<SDFEdgeLightEffectSDFShapeRenderTag>(sdfShape,
        PropertyUpdateType::UPDATE_TYPE_ONLY_VALUE);
    RectF bound(0.0f, 0.0f, 100.0f, 100.0f);
    RSNGRenderShaderHelper::CalcRect(shader, bound);

    sdfShape->transformDrawRect_ = RectF(10.0f, 10.0f, 80.0f, 80.0f);
    EXPECT_FALSE(sdfShape->GetTransformDrawRect().IsEmpty());
    constexpr float shapeLeft = 10.0f;
    constexpr float shapeTop = 15.0f;
    constexpr float shapeWidth = 80.0f;
    constexpr float shapeHeight = 70.0f;
    RectF shapeBound(shapeLeft, shapeTop, shapeWidth, shapeHeight);
    RSNGRenderShapeHelper::CalcRect(sdfShape, shapeBound);
    RectF result = RSNGRenderShaderHelper::CalcRect(shader, bound);
    RectF expected(-outerBorderBloomWidth + shapeLeft, -outerBorderBloomWidth + shapeTop,
        shapeWidth + outerBorderBloomWidth * 2.0f, shapeHeight + outerBorderBloomWidth * 2.0f);
    EXPECT_TRUE(result == expected);
}

/**
 * @tc.name: FrostedGlassEffectCalcRect001
 * @tc.desc: test CalcRect with FROSTED_GLASS_EFFECT and shape nullptr
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, FrostedGlassEffectCalcRect001, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::FROSTED_GLASS_EFFECT);
    ASSERT_NE(shader, nullptr);
    auto frostedGlassEffect = std::static_pointer_cast<RSNGRenderFrostedGlassEffect>(shader);

    std::shared_ptr<RSNGRenderShapeBase> nullShape = nullptr;
    frostedGlassEffect->Setter<FrostedGlassEffectShapeRenderTag>(nullShape,
        PropertyUpdateType::UPDATE_TYPE_ONLY_VALUE);

    RectF bound(0.0f, 0.0f, 100.0f, 100.0f);
    RectF result = RSNGRenderShaderHelper::CalcRect(shader, bound);
    EXPECT_TRUE(result == bound);
}

/**
 * @tc.name: FrostedGlassEffectCalcRect002
 * @tc.desc: test CalcRect with FROSTED_GLASS_EFFECT and shape with empty TransformDrawRect
 * @tc.type: FUNC
+ */
HWTEST_F(RSNGRenderShaderBaseTest, FrostedGlassEffectCalcRect002, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::FROSTED_GLASS_EFFECT);
    ASSERT_NE(shader, nullptr);
    auto frostedGlassEffect = std::static_pointer_cast<RSNGRenderFrostedGlassEffect>(shader);

    auto shape = RSNGRenderShapeBase::Create(RSNGEffectType::SDF_RRECT_SHAPE);
    ASSERT_NE(shape, nullptr);
    EXPECT_TRUE(shape->GetTransformDrawRect().IsEmpty());

    frostedGlassEffect->Setter<FrostedGlassEffectShapeRenderTag>(shape,
        PropertyUpdateType::UPDATE_TYPE_ONLY_VALUE);

    RectF bound(0.0f, 0.0f, 100.0f, 100.0f);
    RSNGRenderShaderHelper::CalcRect(shader, bound);
    EXPECT_FALSE(shape->GetTransformDrawRect().IsEmpty());
}

/**
 * @tc.name: FrostedGlassEffectCalcRect003
 * @tc.desc: test CalcRect with FROSTED_GLASS_EFFECT and shape with non-empty TransformDrawRect
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, FrostedGlassEffectCalcRect003, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::FROSTED_GLASS_EFFECT);
    ASSERT_NE(shader, nullptr);
    auto frostedGlassEffect = std::static_pointer_cast<RSNGRenderFrostedGlassEffect>(shader);

    auto shape = RSNGRenderShapeBase::Create(RSNGEffectType::SDF_RRECT_SHAPE);
    ASSERT_NE(shape, nullptr);
    shape->transformDrawRect_ = RectF(10.0f, 10.0f, 80.0f, 80.0f);
    EXPECT_FALSE(shape->GetTransformDrawRect().IsEmpty());

    frostedGlassEffect->Setter<FrostedGlassEffectShapeRenderTag>(shape,
        PropertyUpdateType::UPDATE_TYPE_ONLY_VALUE);

    RectF bound(0.0f, 0.0f, 100.0f, 100.0f);
    RectF result = RSNGRenderShaderHelper::CalcRect(shader, bound);
    EXPECT_TRUE(result == shape->GetTransformDrawRect());
}

HWTEST_F(RSNGRenderShaderBaseTest, CalcRect_NeedUpdateFalse, TestSize.Level1)
{
    RectF bound(10.0f, 20.0f, 100.0f, 200.0f);
    auto shape = RSNGRenderShapeBase::Create(RSNGEffectType::SDF_UNION_OP_SHAPE);

    ASSERT_NE(shape, nullptr);
    EXPECT_TRUE(shape->GetTransformDrawRect().IsEmpty());

    RectF result = RSNGRenderShapeHelper::CalcRect(shape, bound, false);

    EXPECT_FLOAT_EQ(result.GetLeft(), bound.GetLeft());
    EXPECT_FLOAT_EQ(result.GetTop(), bound.GetTop());
    EXPECT_FLOAT_EQ(result.GetWidth(), bound.GetWidth());
    EXPECT_FLOAT_EQ(result.GetHeight(), bound.GetHeight());
    EXPECT_TRUE(shape->GetTransformDrawRect().IsEmpty());
}

/*
 * @tc.name: CreateBorderSDFShader001
 * @tc.desc: Verify that Create returns a non-null instance for BORDER_SDF_SHADER type
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, CreateBorderSDFShader001, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::BORDER_SDF_SHADER);
    EXPECT_NE(shader, nullptr);
    EXPECT_EQ(shader->GetType(), RSNGEffectType::BORDER_SDF_SHADER);
}

/**
* @tc.name: Create003
* @tc.desc: Verify SPATIAL_GLASS_EFFECT shader creation returns non-empty instance
* @tc.type: FUNC
*/
HWTEST_F(RSNGRenderShaderBaseTest, Create003, TestSize.Level1)
{
    auto spatialGlassEffect = RSNGRenderShaderBase::Create(RSNGEffectType::SPATIAL_GLASS_EFFECT);
    EXPECT_NE(spatialGlassEffect, nullptr);
    EXPECT_EQ(spatialGlassEffect->GetType(), RSNGEffectType::SPATIAL_GLASS_EFFECT);
}

/**
* @tc.name: GetShaderTypeString002
* @tc.desc: Test GetEffectTypeString returns correct string for SPATIAL_GLASS_EFFECT
* @tc.type: FUNC
*/
HWTEST_F(RSNGRenderShaderBaseTest, GetShaderTypeString002, TestSize.Level1)
{
    EXPECT_EQ(RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::SPATIAL_GLASS_EFFECT),
        "SpatialGlassEffect");
}

/**
 * @tc.name: CreateBorderSDFLGColor001
 * @tc.desc: Verify that Create returns a non-null instance for BORDER_SDF_LG_COLOR type
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, CreateBorderSDFLGColor001, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::BORDER_SDF_LG_COLOR);
    EXPECT_NE(shader, nullptr);
    EXPECT_EQ(shader->GetType(), RSNGEffectType::BORDER_SDF_LG_COLOR);
}

/**
 * @tc.name: BorderSDFLGColorPropertyTags001
 * @tc.desc: Test setting and getting properties on BorderSDFLGColor shader
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, BorderSDFLGColorPropertyTags001, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::BORDER_SDF_LG_COLOR);
    ASSERT_NE(shader, nullptr);
    auto lgColor = std::static_pointer_cast<RSNGRenderBorderSDFLGColor>(shader);

    lgColor->Setter<BorderSDFLGColorAngleRenderTag>(45.0f, PropertyUpdateType::UPDATE_TYPE_ONLY_VALUE);
    EXPECT_FLOAT_EQ(lgColor->Getter<BorderSDFLGColorAngleRenderTag>()->Get(), 45.0f);

    lgColor->Setter<BorderSDFLGColorWidthRenderTag>(5.0f, PropertyUpdateType::UPDATE_TYPE_ONLY_VALUE);
    EXPECT_FLOAT_EQ(lgColor->Getter<BorderSDFLGColorWidthRenderTag>()->Get(), 5.0f);

    lgColor->Setter<BorderSDFLGColorIsOutlineRenderTag>(true);
    EXPECT_EQ(lgColor->Getter<BorderSDFLGColorIsOutlineRenderTag>()->Get(), true);

    lgColor->Setter<BorderSDFLGColorIsOutlineRenderTag>(false);
    EXPECT_EQ(lgColor->Getter<BorderSDFLGColorIsOutlineRenderTag>()->Get(), false);

    lgColor->Setter<BorderSDFLGColorColorNumberRenderTag>(3);
    EXPECT_EQ(lgColor->Getter<BorderSDFLGColorColorNumberRenderTag>()->Get(), 3);
}

/**
 * @tc.name: DistortChromaShaderCreate
 * @tc.desc: Test creating DistortChroma shader and verify type
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, DistortChromaShaderCreate, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::DISTORT_CHROMA);
    ASSERT_NE(shader, nullptr);
    EXPECT_EQ(shader->GetType(), RSNGEffectType::DISTORT_CHROMA);
}

/**
 * @tc.name: DistortChromaShaderSetterGetter
 * @tc.desc: Test DistortChroma shader Setter and Getter for properties
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, DistortChromaShaderSetterGetter, TestSize.Level1)
{
    auto shader = std::make_shared<RSNGRenderDistortChroma>();

    float progress = 0.5f;
    shader->Setter<DistortChromaProgressRenderTag>(progress);
    auto progressVal = shader->Getter<DistortChromaProgressRenderTag>();
    ASSERT_NE(progressVal, nullptr);
    EXPECT_FLOAT_EQ(progressVal->Get(), progress);

    Vector2f granularity { 1.0f, 1.0f };
    shader->Setter<DistortChromaGranularityRenderTag>(granularity);
    auto granularityVal = shader->Getter<DistortChromaGranularityRenderTag>();
    ASSERT_NE(granularityVal, nullptr);
    EXPECT_FLOAT_EQ(granularityVal->Get().x_, granularity.x_);

    float frequency = 2.0f;
    shader->Setter<DistortChromaFrequencyRenderTag>(frequency);
    auto frequencyVal = shader->Getter<DistortChromaFrequencyRenderTag>();
    ASSERT_NE(frequencyVal, nullptr);
    EXPECT_FLOAT_EQ(frequencyVal->Get(), frequency);

    float brightness = 1.5f;
    shader->Setter<DistortChromaBrightnessRenderTag>(brightness);
    auto brightnessVal = shader->Getter<DistortChromaBrightnessRenderTag>();
    ASSERT_NE(brightnessVal, nullptr);
    EXPECT_FLOAT_EQ(brightnessVal->Get(), brightness);
}

/**
 * @tc.name: DistortChromaShaderContains
 * @tc.desc: Test DistortChroma shader Contains template interface
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, DistortChromaShaderContains, TestSize.Level1)
{
    auto shader = std::make_shared<RSNGRenderDistortChroma>();
    EXPECT_TRUE(shader->Contains<DistortChromaProgressRenderTag>());
    EXPECT_TRUE(shader->Contains<DistortChromaGranularityRenderTag>());
    EXPECT_TRUE(shader->Contains<DistortChromaFrequencyRenderTag>());
    EXPECT_TRUE(shader->Contains<DistortChromaBrightnessRenderTag>());
}

/**
 * @tc.name: LightCaveShaderSetterGetter
 * @tc.desc: Test LightCave shader Setter and Getter for properties
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, LightCaveShaderSetterGetter, TestSize.Level1)
{
    auto shader = std::make_shared<RSNGRenderLightCave>();

    Vector4f colorA { 1.0f, 1.0f, 1.0f, 1.0f };
    shader->Setter<LightCaveColorARenderTag>(colorA);
    auto colorAVal = shader->Getter<LightCaveColorARenderTag>();
    ASSERT_NE(colorAVal, nullptr);
    EXPECT_FLOAT_EQ(colorAVal->Get().x_, colorA.x_);

    Vector4f colorB { 0.8f, 0.8f, 1.0f, 1.0f };
    shader->Setter<LightCaveColorBRenderTag>(colorB);
    auto colorBVal = shader->Getter<LightCaveColorBRenderTag>();
    ASSERT_NE(colorBVal, nullptr);
    EXPECT_FLOAT_EQ(colorBVal->Get().x_, colorB.x_);

    Vector4f colorC { 0.6f, 0.6f, 1.0f, 1.0f };
    shader->Setter<LightCaveColorCRenderTag>(colorC);
    auto colorCVal = shader->Getter<LightCaveColorCRenderTag>();
    ASSERT_NE(colorCVal, nullptr);
    EXPECT_FLOAT_EQ(colorCVal->Get().x_, colorC.x_);

    Vector2f position { 0.5f, 0.5f };
    shader->Setter<LightCavePositionRenderTag>(position);
    auto positionVal = shader->Getter<LightCavePositionRenderTag>();
    ASSERT_NE(positionVal, nullptr);
    EXPECT_FLOAT_EQ(positionVal->Get().x_, position.x_);

    Vector2f radiusXY { 50.0f, 50.0f };
    shader->Setter<LightCaveRadiusXYRenderTag>(radiusXY);
    auto radiusXYVal = shader->Getter<LightCaveRadiusXYRenderTag>();
    ASSERT_NE(radiusXYVal, nullptr);
    EXPECT_FLOAT_EQ(radiusXYVal->Get().x_, radiusXY.x_);

    float progress = 0.5f;
    shader->Setter<LightCaveProgressRenderTag>(progress);
    auto progressVal = shader->Getter<LightCaveProgressRenderTag>();
    ASSERT_NE(progressVal, nullptr);
    EXPECT_FLOAT_EQ(progressVal->Get(), progress);
}

/**
 * @tc.name: LightCaveShaderContains
 * @tc.desc: Test LightCave shader Contains template interface
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, LightCaveShaderContains, TestSize.Level1)
{
    auto shader = std::make_shared<RSNGRenderLightCave>();
    EXPECT_TRUE(shader->Contains<LightCaveColorARenderTag>());
    EXPECT_TRUE(shader->Contains<LightCaveColorBRenderTag>());
    EXPECT_TRUE(shader->Contains<LightCaveColorCRenderTag>());
    EXPECT_TRUE(shader->Contains<LightCavePositionRenderTag>());
    EXPECT_TRUE(shader->Contains<LightCaveRadiusXYRenderTag>());
    EXPECT_TRUE(shader->Contains<LightCaveProgressRenderTag>());
}

/**
 * @tc.name: AIBarGlowShaderCreate
 * @tc.desc: Test creating AIBarGlow shader and verify type
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, AIBarGlowShaderCreate, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::AIBAR_GLOW);
    ASSERT_NE(shader, nullptr);
    EXPECT_EQ(shader->GetType(), RSNGEffectType::AIBAR_GLOW);
}

/**
 * @tc.name: AIBarGlowShaderSetterGetter
 * @tc.desc: Test AIBarGlow shader Setter and Getter for properties
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, AIBarGlowShaderSetterGetter, TestSize.Level1)
{
    auto shader = std::make_shared<RSNGRenderAIBarGlow>();

    Vector4f ltwh { 0.0f, 0.0f, 100.0f, 100.0f };
    shader->Setter<AIBarGlowLTWHRenderTag>(ltwh);
    auto ltwhVal = shader->Getter<AIBarGlowLTWHRenderTag>();
    ASSERT_NE(ltwhVal, nullptr);
    EXPECT_FLOAT_EQ(ltwhVal->Get().z_, ltwh.z_);

    float stretchFactor = 1.0f;
    shader->Setter<AIBarGlowStretchFactorRenderTag>(stretchFactor);
    auto stretchFactorVal = shader->Getter<AIBarGlowStretchFactorRenderTag>();
    ASSERT_NE(stretchFactorVal, nullptr);
    EXPECT_FLOAT_EQ(stretchFactorVal->Get(), stretchFactor);

    Vector4f color0 { 1.0f, 1.0f, 1.0f, 1.0f };
    shader->Setter<AIBarGlowColor0RenderTag>(color0);
    auto color0Val = shader->Getter<AIBarGlowColor0RenderTag>();
    ASSERT_NE(color0Val, nullptr);
    EXPECT_FLOAT_EQ(color0Val->Get().x_, color0.x_);

    float progress = 0.5f;
    shader->Setter<AIBarGlowProgressRenderTag>(progress);
    auto progressVal = shader->Getter<AIBarGlowProgressRenderTag>();
    ASSERT_NE(progressVal, nullptr);
    EXPECT_FLOAT_EQ(progressVal->Get(), progress);

    float strength = 1.0f;
    shader->Setter<AIBarGlowStrengthRenderTag>(strength);
    auto strengthVal = shader->Getter<AIBarGlowStrengthRenderTag>();
    ASSERT_NE(strengthVal, nullptr);
}

/**
 * @tc.name: AIBarGlowShaderContains
 * @tc.desc: Test AIBarGlow shader Contains template interface
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, AIBarGlowShaderContains, TestSize.Level1)
{
    auto shader = std::make_shared<RSNGRenderAIBarGlow>();
    EXPECT_TRUE(shader->Contains<AIBarGlowLTWHRenderTag>());
    EXPECT_TRUE(shader->Contains<AIBarGlowStretchFactorRenderTag>());
    EXPECT_TRUE(shader->Contains<AIBarGlowColor0RenderTag>());
    EXPECT_TRUE(shader->Contains<AIBarGlowProgressRenderTag>());
    EXPECT_TRUE(shader->Contains<AIBarGlowStrengthRenderTag>());
}

/**
 * @tc.name: RoundedRectFlowlightShaderCreate
 * @tc.desc: Test creating RoundedRectFlowlight shader and verify type
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, RoundedRectFlowlightShaderCreate, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::ROUNDED_RECT_FLOWLIGHT);
    ASSERT_NE(shader, nullptr);
    EXPECT_EQ(shader->GetType(), RSNGEffectType::ROUNDED_RECT_FLOWLIGHT);
}

/**
 * @tc.name: RoundedRectFlowlightShaderSetterGetter
 * @tc.desc: Test RoundedRectFlowlight shader Setter and Getter for properties
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, RoundedRectFlowlightShaderSetterGetter, TestSize.Level1)
{
    auto shader = std::make_shared<RSNGRenderRoundedRectFlowlight>();

    Vector2f startEndPosition { 0.0f, 1.0f };
    shader->Setter<RoundedRectFlowlightStartEndPositionRenderTag>(startEndPosition);
    auto startEndPositionVal = shader->Getter<RoundedRectFlowlightStartEndPositionRenderTag>();
    ASSERT_NE(startEndPositionVal, nullptr);
    EXPECT_FLOAT_EQ(startEndPositionVal->Get().x_, startEndPosition.x_);

    float waveLength = 0.2f;
    shader->Setter<RoundedRectFlowlightWaveLengthRenderTag>(waveLength);
    auto waveLengthVal = shader->Getter<RoundedRectFlowlightWaveLengthRenderTag>();
    ASSERT_NE(waveLengthVal, nullptr);
    EXPECT_FLOAT_EQ(waveLengthVal->Get(), waveLength);

    float cornerRadius = 10.0f;
    shader->Setter<RoundedRectFlowlightCornerRadiusRenderTag>(cornerRadius);
    auto cornerRadiusVal = shader->Getter<RoundedRectFlowlightCornerRadiusRenderTag>();
    ASSERT_NE(cornerRadiusVal, nullptr);
    EXPECT_FLOAT_EQ(cornerRadiusVal->Get(), cornerRadius);

    float brightness = 1.0f;
    shader->Setter<RoundedRectFlowlightBrightnessRenderTag>(brightness);
    auto brightnessVal = shader->Getter<RoundedRectFlowlightBrightnessRenderTag>();
    ASSERT_NE(brightnessVal, nullptr);
    EXPECT_FLOAT_EQ(brightnessVal->Get(), brightness);

    float progress = 0.5f;
    shader->Setter<RoundedRectFlowlightProgressRenderTag>(progress);
    auto progressVal = shader->Getter<RoundedRectFlowlightProgressRenderTag>();
    ASSERT_NE(progressVal, nullptr);
    EXPECT_FLOAT_EQ(progressVal->Get(), progress);
}

/**
 * @tc.name: RoundedRectFlowlightShaderContains
 * @tc.desc: Test RoundedRectFlowlight shader Contains template interface
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, RoundedRectFlowlightShaderContains, TestSize.Level1)
{
    auto shader = std::make_shared<RSNGRenderRoundedRectFlowlight>();
    EXPECT_TRUE(shader->Contains<RoundedRectFlowlightStartEndPositionRenderTag>());
    EXPECT_TRUE(shader->Contains<RoundedRectFlowlightWaveLengthRenderTag>());
    EXPECT_TRUE(shader->Contains<RoundedRectFlowlightCornerRadiusRenderTag>());
    EXPECT_TRUE(shader->Contains<RoundedRectFlowlightBrightnessRenderTag>());
    EXPECT_TRUE(shader->Contains<RoundedRectFlowlightProgressRenderTag>());
}

/**
 * @tc.name: GradientFlowColorsShaderCreate
 * @tc.desc: Test creating GradientFlowColors shader and verify type
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, GradientFlowColorsShaderCreate, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::GRADIENT_FLOW_COLORS);
    ASSERT_NE(shader, nullptr);
    EXPECT_EQ(shader->GetType(), RSNGEffectType::GRADIENT_FLOW_COLORS);
}

/**
 * @tc.name: GradientFlowColorsShaderSetterGetter
 * @tc.desc: Test GradientFlowColors shader Setter and Getter for properties
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, GradientFlowColorsShaderSetterGetter, TestSize.Level1)
{
    auto shader = std::make_shared<RSNGRenderGradientFlowColors>();

    Vector4f color0 { 1.0f, 1.0f, 1.0f, 1.0f };
    shader->Setter<GradientFlowColorsColor0RenderTag>(color0);
    auto color0Val = shader->Getter<GradientFlowColorsColor0RenderTag>();
    ASSERT_NE(color0Val, nullptr);
    EXPECT_FLOAT_EQ(color0Val->Get().x_, color0.x_);

    Vector4f color1 { 0.8f, 0.8f, 1.0f, 1.0f };
    shader->Setter<GradientFlowColorsColor1RenderTag>(color1);
    auto color1Val = shader->Getter<GradientFlowColorsColor1RenderTag>();
    ASSERT_NE(color1Val, nullptr);
    EXPECT_FLOAT_EQ(color1Val->Get().x_, color1.x_);

    float gradientBegin = 0.0f;
    shader->Setter<GradientFlowColorsGradientBeginRenderTag>(gradientBegin);
    auto gradientBeginVal = shader->Getter<GradientFlowColorsGradientBeginRenderTag>();
    ASSERT_NE(gradientBeginVal, nullptr);
    EXPECT_FLOAT_EQ(gradientBeginVal->Get(), gradientBegin);

    float gradientEnd = 1.0f;
    shader->Setter<GradientFlowColorsGradientEndRenderTag>(gradientEnd);
    auto gradientEndVal = shader->Getter<GradientFlowColorsGradientEndRenderTag>();
    ASSERT_NE(gradientEndVal, nullptr);
    EXPECT_FLOAT_EQ(gradientEndVal->Get(), gradientEnd);

    float effectAlpha = 1.0f;
    shader->Setter<GradientFlowColorsEffectAlphaRenderTag>(effectAlpha);
    auto effectAlphaVal = shader->Getter<GradientFlowColorsEffectAlphaRenderTag>();
    ASSERT_NE(effectAlphaVal, nullptr);
    EXPECT_FLOAT_EQ(effectAlphaVal->Get(), effectAlpha);

    float progress = 0.5f;
    shader->Setter<GradientFlowColorsProgressRenderTag>(progress);
    auto progressVal = shader->Getter<GradientFlowColorsProgressRenderTag>();
    ASSERT_NE(progressVal, nullptr);
    EXPECT_FLOAT_EQ(progressVal->Get(), progress);
}

/**
 * @tc.name: GradientFlowColorsShaderContains
 * @tc.desc: Test GradientFlowColors shader Contains template interface
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, GradientFlowColorsShaderContains, TestSize.Level1)
{
    auto shader = std::make_shared<RSNGRenderGradientFlowColors>();
    EXPECT_TRUE(shader->Contains<GradientFlowColorsColor0RenderTag>());
    EXPECT_TRUE(shader->Contains<GradientFlowColorsColor1RenderTag>());
    EXPECT_TRUE(shader->Contains<GradientFlowColorsGradientBeginRenderTag>());
    EXPECT_TRUE(shader->Contains<GradientFlowColorsGradientEndRenderTag>());
    EXPECT_TRUE(shader->Contains<GradientFlowColorsEffectAlphaRenderTag>());
    EXPECT_TRUE(shader->Contains<GradientFlowColorsProgressRenderTag>());
}

/**
 * @tc.name: CircleFlowlightShaderCreate
 * @tc.desc: Test creating CircleFlowlight shader and verify type
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, CircleFlowlightShaderCreate, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::CIRCLE_FLOWLIGHT);
    ASSERT_NE(shader, nullptr);
    EXPECT_EQ(shader->GetType(), RSNGEffectType::CIRCLE_FLOWLIGHT);
}

/**
 * @tc.name: CircleFlowlightShaderSetterGetter
 * @tc.desc: Test CircleFlowlight shader Setter and Getter for properties
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, CircleFlowlightShaderSetterGetter, TestSize.Level1)
{
    auto shader = std::make_shared<RSNGRenderCircleFlowlight>();

    Vector4f color0 { 1.0f, 1.0f, 1.0f, 1.0f };
    shader->Setter<CircleFlowlightColor0RenderTag>(color0);
    auto color0Val = shader->Getter<CircleFlowlightColor0RenderTag>();
    ASSERT_NE(color0Val, nullptr);
    EXPECT_FLOAT_EQ(color0Val->Get().x_, color0.x_);

    Vector4f color1 { 0.8f, 0.8f, 1.0f, 1.0f };
    shader->Setter<CircleFlowlightColor1RenderTag>(color1);
    auto color1Val = shader->Getter<CircleFlowlightColor1RenderTag>();
    ASSERT_NE(color1Val, nullptr);
    EXPECT_FLOAT_EQ(color1Val->Get().x_, color1.x_);

    Vector4f rotationFrequency { 1.0f, 1.0f, 1.0f, 1.0f };
    shader->Setter<CircleFlowlightRotationFrequencyRenderTag>(rotationFrequency);
    auto rotationFrequencyVal = shader->Getter<CircleFlowlightRotationFrequencyRenderTag>();
    ASSERT_NE(rotationFrequencyVal, nullptr);
    EXPECT_FLOAT_EQ(rotationFrequencyVal->Get().x_, rotationFrequency.x_);

    float progress = 0.5f;
    shader->Setter<CircleFlowlightProgressRenderTag>(progress);
    auto progressVal = shader->Getter<CircleFlowlightProgressRenderTag>();
    ASSERT_NE(progressVal, nullptr);
    EXPECT_FLOAT_EQ(progressVal->Get(), progress);

    float strength = 1.0f;
    shader->Setter<CircleFlowlightStrengthRenderTag>(strength);
    auto strengthVal = shader->Getter<CircleFlowlightStrengthRenderTag>();
    ASSERT_NE(strengthVal, nullptr);
}

/**
 * @tc.name: CircleFlowlightShaderContains
 * @tc.desc: Test CircleFlowlight shader Contains template interface
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, CircleFlowlightShaderContains, TestSize.Level1)
{
    auto shader = std::make_shared<RSNGRenderCircleFlowlight>();
    EXPECT_TRUE(shader->Contains<CircleFlowlightColor0RenderTag>());
    EXPECT_TRUE(shader->Contains<CircleFlowlightColor1RenderTag>());
    EXPECT_TRUE(shader->Contains<CircleFlowlightRotationFrequencyRenderTag>());
    EXPECT_TRUE(shader->Contains<CircleFlowlightProgressRenderTag>());
    EXPECT_TRUE(shader->Contains<CircleFlowlightStrengthRenderTag>());
}

/**
 * @tc.name: ColorGradientEffectShaderCreate
 * @tc.desc: Test creating ColorGradientEffect shader and verify type
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, ColorGradientEffectShaderCreate, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::COLOR_GRADIENT_EFFECT);
    ASSERT_NE(shader, nullptr);
    EXPECT_EQ(shader->GetType(), RSNGEffectType::COLOR_GRADIENT_EFFECT);
}

/**
 * @tc.name: ColorGradientEffectShaderContains
 * @tc.desc: Test ColorGradientEffect shader Contains template interface
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, ColorGradientEffectShaderContains, TestSize.Level1)
{
    auto shader = std::make_shared<RSNGRenderColorGradientEffect>();
    EXPECT_TRUE(shader->Contains<ColorGradientEffectColor0RenderTag>());
    EXPECT_TRUE(shader->Contains<ColorGradientEffectColor1RenderTag>());
    EXPECT_TRUE(shader->Contains<ColorGradientEffectPosition0RenderTag>());
    EXPECT_TRUE(shader->Contains<ColorGradientEffectPosition1RenderTag>());
    EXPECT_TRUE(shader->Contains<ColorGradientEffectColorNumberRenderTag>());
    EXPECT_TRUE(shader->Contains<ColorGradientEffectBrightnessRenderTag>());
}

/**
 * @tc.name: ApplyCacheConfigToGEContainer_NullContainer
 * @tc.desc: Verify ApplyCacheConfigToGEContainer handles null container gracefully
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, ApplyCacheConfigToGEContainer_NullContainer, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::CONTOUR_DIAGONAL_FLOW_LIGHT);
    ASSERT_NE(shader, nullptr);
    shader->SetCachePolicy(RSFrameCacheLevel::PER_EFFECT, { RSFrameSkipMode::NONE, 0 });
    std::shared_ptr<Drawing::GEVisualEffectContainer> ge = nullptr;
    EXPECT_EQ(shader->ApplyCacheConfigToGEContainer(ge), nullptr);
    EXPECT_EQ(ge, nullptr);
}

/**
 * @tc.name: ApplyCacheConfigToGEContainer_AllNone_RemovesCacheStore
 * @tc.desc: Verify ApplyCacheConfigToGEContainer removes cache store when all effects have NONE level
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, ApplyCacheConfigToGEContainer_AllNone_RemovesCacheStore, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::CONTOUR_DIAGONAL_FLOW_LIGHT);
    ASSERT_NE(shader, nullptr);
    auto ge = std::make_shared<Drawing::GEVisualEffectContainer>();
    ge->EnsureCacheStore();
    EXPECT_NE(ge->GetCacheStore(), nullptr);
    shader->ApplyCacheConfigToGEContainer(ge);
    EXPECT_EQ(ge->GetCacheStore(), nullptr);
}

/**
 * @tc.name: ApplyCacheConfigToGEContainer_AllNone_ReturnsNullConfig
 * @tc.desc: Verify ApplyCacheConfigToGEContainer returns null config for all-NONE chains
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, ApplyCacheConfigToGEContainer_AllNone_ReturnsNullConfig, TestSize.Level1)
{
    auto head = RSNGRenderShaderBase::Create(RSNGEffectType::CONTOUR_DIAGONAL_FLOW_LIGHT);
    ASSERT_NE(head, nullptr);
    auto tail = RSNGRenderShaderBase::Create(RSNGEffectType::DOT_MATRIX_SHADER);
    ASSERT_NE(tail, nullptr);
    head->nextEffect_ = tail;

    auto ge = std::make_shared<Drawing::GEVisualEffectContainer>();
    EXPECT_EQ(head->ApplyCacheConfigToGEContainer(ge), nullptr);
}

/**
 * @tc.name: ApplyCacheConfigToGEContainer_Container_KeepsContainerPolicyOnly
 * @tc.desc: Verify the returned config keeps only containerPolicy for CONTAINER chains
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, ApplyCacheConfigToGEContainer_Container_KeepsContainerPolicyOnly, TestSize.Level1)
{
    auto head = RSNGRenderShaderBase::Create(RSNGEffectType::CONTOUR_DIAGONAL_FLOW_LIGHT);
    ASSERT_NE(head, nullptr);
    head->SetCachePolicy(RSFrameCacheLevel::PER_EFFECT, { RSFrameSkipMode::ON_PARAM_SAME, 20 });
    auto tail = RSNGRenderShaderBase::Create(RSNGEffectType::DOT_MATRIX_SHADER);
    ASSERT_NE(tail, nullptr);
    tail->SetCachePolicy(RSFrameCacheLevel::CONTAINER, { RSFrameSkipMode::FIXED_RATE, 30 });
    head->nextEffect_ = tail;

    auto ge = std::make_shared<Drawing::GEVisualEffectContainer>();
    head->AppendToGEContainer(ge);
    auto config = head->ApplyCacheConfigToGEContainer(ge);
    ASSERT_NE(config, nullptr);
    EXPECT_EQ(config->containerPolicy.mode, RSFrameSkipMode::FIXED_RATE);
    EXPECT_EQ(config->containerPolicy.targetRate, 30);
    EXPECT_TRUE(config->perEffectPolicies.empty());
}

/**
 * @tc.name: ApplyCacheConfigToGEContainer_PerEffect_KeepsSlotAlignment
 * @tc.desc: Verify the returned config backfills NONE slots so policies align with filters
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, ApplyCacheConfigToGEContainer_PerEffect_KeepsSlotAlignment, TestSize.Level1)
{
    auto head = RSNGRenderShaderBase::Create(RSNGEffectType::CONTOUR_DIAGONAL_FLOW_LIGHT);
    ASSERT_NE(head, nullptr);
    head->SetCachePolicy(RSFrameCacheLevel::PER_EFFECT, { RSFrameSkipMode::ON_PARAM_SAME, 20 });
    auto mid = RSNGRenderShaderBase::Create(RSNGEffectType::AURORA_NOISE);
    ASSERT_NE(mid, nullptr);
    auto tail = RSNGRenderShaderBase::Create(RSNGEffectType::DOT_MATRIX_SHADER);
    ASSERT_NE(tail, nullptr);
    tail->SetCachePolicy(RSFrameCacheLevel::PER_EFFECT, { RSFrameSkipMode::FIXED_RATE, 30 });
    head->nextEffect_ = mid;
    mid->nextEffect_ = tail;

    auto ge = std::make_shared<Drawing::GEVisualEffectContainer>();
    head->AppendToGEContainer(ge);
    auto config = head->ApplyCacheConfigToGEContainer(ge);
    ASSERT_NE(config, nullptr);
    ASSERT_EQ(config->perEffectPolicies.size(), 3u);
    EXPECT_FALSE(config->perEffectPolicies[0].key.empty());
    EXPECT_EQ(config->perEffectPolicies[0].policy.mode, RSFrameSkipMode::ON_PARAM_SAME);
    EXPECT_EQ(config->perEffectPolicies[0].policy.targetRate, 20);
    EXPECT_EQ(config->perEffectPolicies[1].policy.mode, RSFrameSkipMode::NONE);
    EXPECT_EQ(config->perEffectPolicies[1].policy.targetRate, 0);
    EXPECT_EQ(config->perEffectPolicies[2].policy.mode, RSFrameSkipMode::FIXED_RATE);
    EXPECT_EQ(config->perEffectPolicies[2].policy.targetRate, 30);
}

/**
 * @tc.name: RefreshCacheSkipInterval_UpdatesIntervalWithoutInvalidation
 * @tc.desc: Verify RefreshCacheSkipInterval re-derives the interval after a rate change
 *           and keeps the cached container image valid
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, RefreshCacheSkipInterval_UpdatesIntervalWithoutInvalidation, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::AURORA_NOISE);
    ASSERT_NE(shader, nullptr);
    shader->SetCachePolicy(RSFrameCacheLevel::CONTAINER, { RSFrameSkipMode::FIXED_RATE, 30 });
    auto ge = std::make_shared<Drawing::GEVisualEffectContainer>();
    shader->AppendToGEContainer(ge);

    // 30 fps against 120 Hz vsync -> skip ceil(120/30) - 1 = 3 frames.
    RSFilterSkipFrameController::SetCurrentVsyncRefreshRate(120);
    auto config = shader->ApplyCacheConfigToGEContainer(ge);
    ASSERT_NE(config, nullptr);
    auto store = ge->GetCacheStore();
    ASSERT_NE(store, nullptr);
    EXPECT_EQ(store->GetSkipPolicy().skipInterval, 3u);

    // Simulate a cached container image produced under the old interval.
    store->GetContainerCacheData().valid = true;

    // vsync rate drops to 60 Hz: the refresh must only re-derive the interval.
    RSFilterSkipFrameController::SetCurrentVsyncRefreshRate(60);
    RSNGRenderShaderBase::RefreshCacheSkipInterval(config.get(), ge);
    EXPECT_EQ(store->GetSkipPolicy().skipInterval, 1u);
    EXPECT_TRUE(store->IsContainerCacheValid());
}

/**
 * @tc.name: RefreshCacheSkipInterval_PerEffect_UpdatesIntervalsWithoutInvalidation
 * @tc.desc: Verify RefreshCacheSkipInterval re-derives each per-effect interval after a
 *           rate change, skips empty-key slots and keeps per-effect caches valid
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, RefreshCacheSkipInterval_PerEffect_UpdatesIntervalsWithoutInvalidation,
    TestSize.Level1)
{
    auto head = RSNGRenderShaderBase::Create(RSNGEffectType::CONTOUR_DIAGONAL_FLOW_LIGHT);
    ASSERT_NE(head, nullptr);
    head->SetCachePolicy(RSFrameCacheLevel::PER_EFFECT, { RSFrameSkipMode::FIXED_RATE, 30 });
    auto tail = RSNGRenderShaderBase::Create(RSNGEffectType::DOT_MATRIX_SHADER);
    ASSERT_NE(tail, nullptr);
    tail->SetCachePolicy(RSFrameCacheLevel::PER_EFFECT, { RSFrameSkipMode::FIXED_RATE, 24 });
    head->nextEffect_ = tail;

    auto ge = std::make_shared<Drawing::GEVisualEffectContainer>();
    head->AppendToGEContainer(ge);

    // At 120 Hz: 30 fps -> skip 3, 24 fps -> skip 4.
    RSFilterSkipFrameController::SetCurrentVsyncRefreshRate(120);
    auto config = head->ApplyCacheConfigToGEContainer(ge);
    ASSERT_NE(config, nullptr);
    ASSERT_EQ(config->perEffectPolicies.size(), 2u);
    auto store = ge->GetCacheStore();
    ASSERT_NE(store, nullptr);
    // Copy the keys: push_back below may reallocate perEffectPolicies and
    // invalidate references into the old storage.
    const auto key0 = config->perEffectPolicies[0].key;
    const auto key1 = config->perEffectPolicies[1].key;
    EXPECT_EQ(store->GetEffectSkipPolicy(key0).skipInterval, 3u);
    EXPECT_EQ(store->GetEffectSkipPolicy(key1).skipInterval, 4u);
    store->GetEffectCache(key0)->valid = true;

    // Slot without a matching chained filter (empty key): must be skipped on refresh.
    config->perEffectPolicies.push_back({});

    // At 60 Hz: 30 fps -> skip 1, 24 fps -> ceil(60/24) - 1 = 2.
    RSFilterSkipFrameController::SetCurrentVsyncRefreshRate(60);
    RSNGRenderShaderBase::RefreshCacheSkipInterval(config.get(), ge);
    EXPECT_EQ(store->GetEffectSkipPolicy(key0).skipInterval, 1u);
    EXPECT_EQ(store->GetEffectSkipPolicy(key1).skipInterval, 2u);
    EXPECT_TRUE(store->GetEffectCache(key0)->valid);
}

/**
 * @tc.name: RefreshCacheSkipInterval_NullArgs_NoOp
 * @tc.desc: Verify RefreshCacheSkipInterval is a no-op with null config, null container
 *           or a container without a cache store
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, RefreshCacheSkipInterval_NullArgs_NoOp, TestSize.Level1)
{
    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::AURORA_NOISE);
    ASSERT_NE(shader, nullptr);
    shader->SetCachePolicy(RSFrameCacheLevel::CONTAINER, { RSFrameSkipMode::FIXED_RATE, 30 });
    auto ge = std::make_shared<Drawing::GEVisualEffectContainer>();
    shader->AppendToGEContainer(ge);

    RSFilterSkipFrameController::SetCurrentVsyncRefreshRate(120);
    auto config = shader->ApplyCacheConfigToGEContainer(ge);
    ASSERT_NE(config, nullptr);
    auto store = ge->GetCacheStore();
    ASSERT_NE(store, nullptr);
    EXPECT_EQ(store->GetSkipPolicy().skipInterval, 3u);

    // Null config: nothing changes.
    RSNGRenderShaderBase::RefreshCacheSkipInterval(nullptr, ge);
    EXPECT_EQ(store->GetSkipPolicy().skipInterval, 3u);

    // Null container: no crash.
    std::shared_ptr<Drawing::GEVisualEffectContainer> nullGe;
    RSNGRenderShaderBase::RefreshCacheSkipInterval(config.get(), nullGe);

    // Container without a store: no crash.
    auto storelessGe = std::make_shared<Drawing::GEVisualEffectContainer>();
    RSNGRenderShaderBase::RefreshCacheSkipInterval(config.get(), storelessGe);
}

/**
 * @tc.name: ApplyCacheConfigToGEContainer_LevelTransition_RearmsInheritedStore
 * @tc.desc: Verify a level change re-arms a store inherited via UpdateCacheDataFrom,
 *           whose cache level is stale from the previous policy
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, ApplyCacheConfigToGEContainer_LevelTransition_RearmsInheritedStore,
    TestSize.Level1)
{
    auto containerShader = RSNGRenderShaderBase::Create(RSNGEffectType::AURORA_NOISE);
    ASSERT_NE(containerShader, nullptr);
    containerShader->SetCachePolicy(RSFrameCacheLevel::CONTAINER, { RSFrameSkipMode::ON_PARAM_SAME, 0 });
    auto ge1 = std::make_shared<Drawing::GEVisualEffectContainer>();
    containerShader->AppendToGEContainer(ge1);
    containerShader->ApplyCacheConfigToGEContainer(ge1);
    ASSERT_NE(ge1->GetCacheStore(), nullptr);
    EXPECT_EQ(ge1->GetCacheStore()->GetCacheLevel(), GEFrameCacheLevel::CONTAINER);

    // OnSync path: a fresh container inherits the previous store, whose level
    // is stale until the new chain's policy re-arms it.
    auto perEffectHead = RSNGRenderShaderBase::Create(RSNGEffectType::CONTOUR_DIAGONAL_FLOW_LIGHT);
    ASSERT_NE(perEffectHead, nullptr);
    perEffectHead->SetCachePolicy(RSFrameCacheLevel::PER_EFFECT, { RSFrameSkipMode::ON_PARAM_SAME, 0 });
    auto perEffectTail = RSNGRenderShaderBase::Create(RSNGEffectType::DOT_MATRIX_SHADER);
    ASSERT_NE(perEffectTail, nullptr);
    perEffectTail->SetCachePolicy(RSFrameCacheLevel::PER_EFFECT, { RSFrameSkipMode::FIXED_RATE, 30 });
    perEffectHead->nextEffect_ = perEffectTail;
    auto ge2 = std::make_shared<Drawing::GEVisualEffectContainer>();
    perEffectHead->AppendToGEContainer(ge2);
    ge2->UpdateCacheDataFrom(ge1);
    perEffectHead->ApplyCacheConfigToGEContainer(ge2);
    ASSERT_NE(ge2->GetCacheStore(), nullptr);
    EXPECT_EQ(ge2->GetCacheStore()->GetCacheLevel(), GEFrameCacheLevel::PER_EFFECT);

    // And back to CONTAINER on another inherited store.
    auto containerShader2 = RSNGRenderShaderBase::Create(RSNGEffectType::AURORA_NOISE);
    ASSERT_NE(containerShader2, nullptr);
    containerShader2->SetCachePolicy(RSFrameCacheLevel::CONTAINER, { RSFrameSkipMode::ON_PARAM_SAME, 0 });
    auto ge3 = std::make_shared<Drawing::GEVisualEffectContainer>();
    containerShader2->AppendToGEContainer(ge3);
    ge3->UpdateCacheDataFrom(ge2);
    containerShader2->ApplyCacheConfigToGEContainer(ge3);
    ASSERT_NE(ge3->GetCacheStore(), nullptr);
    EXPECT_EQ(ge3->GetCacheStore()->GetCacheLevel(), GEFrameCacheLevel::CONTAINER);
}

/**
 * @tc.name: TrailerUnmarshal_NegativeTargetRate_Preserved
 * @tc.desc: Verify OnUnmarshalCachePolicy keeps a negative targetRate as-is;
 *           the conversion guard turns it into "no skipping" at the consumer
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderShaderBaseTest, TrailerUnmarshal_NegativeTargetRate_Preserved, TestSize.Level1)
{
    Parcel parcel;
    int32_t validLevel = static_cast<int32_t>(RSFrameCacheLevel::CONTAINER);
    int32_t validMode = static_cast<int32_t>(RSFrameSkipMode::FIXED_RATE);
    int32_t negativeRate = -30;
    ASSERT_TRUE(RSMarshallingHelper::Marshalling(parcel, validLevel));
    ASSERT_TRUE(RSMarshallingHelper::Marshalling(parcel, validMode));
    ASSERT_TRUE(RSMarshallingHelper::Marshalling(parcel, negativeRate));
    parcel.RewindRead(0);

    auto shader = RSNGRenderShaderBase::Create(RSNGEffectType::FLOW_LIGHT_SWEEP);
    ASSERT_NE(shader, nullptr);
    ASSERT_TRUE(shader->OnUnmarshalTrailerData(parcel, TRAILER_FLAG_CACHE_POLICY));
    EXPECT_EQ(shader->GetFrameCacheLevel(), RSFrameCacheLevel::CONTAINER);
    EXPECT_EQ(shader->GetFrameSkipPolicy().mode, RSFrameSkipMode::FIXED_RATE);
    EXPECT_EQ(shader->GetFrameSkipPolicy().targetRate, -30);
    // Consumer-side guard: a non-positive rate must not produce skipping.
    EXPECT_EQ(RSFilterSkipFrameController::CalCacheUpdateIntervalByRate(-30), 0);
}
} // namespace OHOS::Rosen
