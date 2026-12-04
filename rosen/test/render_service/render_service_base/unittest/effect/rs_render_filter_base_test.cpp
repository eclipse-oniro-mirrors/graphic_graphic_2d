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

#include "effect/rs_render_filter_base.h"
#include "effect/rs_render_mask_base.h"
#include "effect/rs_render_shape_base.h"
#include "gtest/gtest.h"
#include "ge_visual_effect.h"
#include "ge_visual_effect_container.h"
#include "parcel.h"
#include "render/rs_path.h"

using namespace testing;
using namespace testing::ext;
namespace OHOS::Rosen {

class RSNGRenderFilterBaseTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};
void RSNGRenderFilterBaseTest::SetUpTestCase() {}
void RSNGRenderFilterBaseTest::TearDownTestCase() {}
void RSNGRenderFilterBaseTest::SetUp() {}
void RSNGRenderFilterBaseTest::TearDown() {}

/**
 * @tc.name: UpdateToGEContainer001
 * @tc.desc: 
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderFilterBaseTest, UpdateToGEContainer001, TestSize.Level1)
{
    std::shared_ptr<RSNGRenderFilterBase> filter = RSNGRenderFilterBase::Create(RSNGEffectType::BLUR);
    std::shared_ptr<RSNGRenderFilterBase> filterNull = nullptr;
    std::shared_ptr<Drawing::GEVisualEffectContainer> container = std::make_shared<Drawing::GEVisualEffectContainer>();
    std::shared_ptr<Drawing::GEVisualEffectContainer> containerNull = nullptr;
    {
        RSNGRenderFilterHelper::UpdateToGEContainer(filter, containerNull);
    }
    {
        RSNGRenderFilterHelper::UpdateToGEContainer(filter, container);
    }
    {
        RSNGRenderFilterHelper::UpdateToGEContainer(filterNull, container);
    }
    {
        RSNGRenderFilterHelper::UpdateToGEContainer(filter, container);
    }
    EXPECT_NE(filter, nullptr);
}

/**
 * @tc.name: UpdateVisualEffectParamImpl001
 * @tc.desc: test UpdateVisualEffectParamImpl
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderFilterBaseTest, UpdateVisualEffectParamImpl001, TestSize.Level1)
{
    auto testEffect = std::make_shared<Drawing::GEVisualEffect>(
        RSNGRenderEffectHelper::GetEffectTypeString(RSNGEffectType::DISPLACEMENT_DISTORT));
    EXPECT_NE(testEffect, nullptr);

    std::shared_ptr<RSNGRenderRippleMask> mask = nullptr;
    RSNGRenderEffectHelper::UpdateVisualEffectParamImpl(*testEffect, "test", mask);
    mask = std::make_shared<RSNGRenderRippleMask>();
    RSNGRenderEffectHelper::UpdateVisualEffectParamImpl(*testEffect, "test", mask);

    std::vector<Vector2f> points = { {0.0f, 0.0f}, {1.0f, 1.0f} };
    RSNGRenderEffectHelper::UpdateVisualEffectParamImpl(*testEffect, "test", points);

    bool testBool = false;
    RSNGRenderEffectHelper::UpdateVisualEffectParamImpl(*testEffect, "test", testBool);

    EXPECT_NE(testEffect, nullptr);
}

/**
 * @tc.name: CalculatePropTagHashImplFloat
 * @tc.desc: test CalculatePropTagHashImpl(uint32_t& hash, float value)
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderFilterBaseTest, CalculatePropTagHashImplFloat, TestSize.Level1)
{
    uint32_t hash = 0;
    float value = 3.3f;
    RSNGRenderEffectHelper::CalculatePropTagHashImpl(hash, value);
    EXPECT_NE(hash, 0);
}

/**
 * @tc.name: CalculatePropTagHashImplBool
 * @tc.desc: test CalculatePropTagHashImpl(uint32_t& hash, bool value)
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderFilterBaseTest, CalculatePropTagHashImplBool, TestSize.Level1)
{
    uint32_t hash = 0;
    bool value = true;
    RSNGRenderEffectHelper::CalculatePropTagHashImpl(hash, value);
    EXPECT_NE(hash, 0);
}

/**
 * @tc.name: CalculatePropTagHashImplVector4f
 * @tc.desc: test CalculatePropTagHashImpl(uint32_t& hash, const Vector4f& value)
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderFilterBaseTest, CalculatePropTagHashImplVector4f, TestSize.Level1)
{
    uint32_t hash = 0;
    const Vector4f value = {1.0f, 2.1f, 3.2f, 4.3f};
    RSNGRenderEffectHelper::CalculatePropTagHashImpl(hash, value);
    EXPECT_NE(hash, 0);
}

/**
 * @tc.name: CalculatePropTagHashImplVector3f
 * @tc.desc: test CalculatePropTagHashImpl(uint32_t& hash, const Vector3f& value)
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderFilterBaseTest, CalculatePropTagHashImplVector3f, TestSize.Level1)
{
    uint32_t hash = 0;
    const Vector3f value = {1.0f, 2.1f, 3.2f};
    RSNGRenderEffectHelper::CalculatePropTagHashImpl(hash, value);
    EXPECT_NE(hash, 0);
}

/**
 * @tc.name: CalculatePropTagHashImplVector2f
 * @tc.desc: test CalculatePropTagHashImpl(uint32_t& hash, const Vector2f& value)
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderFilterBaseTest, CalculatePropTagHashImplVector2f, TestSize.Level1)
{
    uint32_t hash = 0;
    const Vector2f value = {1.0f, 2.1f};
    RSNGRenderEffectHelper::CalculatePropTagHashImpl(hash, value);
    EXPECT_NE(hash, 0);
}

/**
 * @tc.name: CalculatePropTagHashImplRSNGRenderMaskBase
 * @tc.desc: test CalculatePropTagHashImpl(uint32_t& hash, std::shared_ptr<RSNGRenderMaskBase> value)
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderFilterBaseTest, CalculatePropTagHashImplRSNGRenderMaskBase, TestSize.Level1)
{
    uint32_t hash = 0;
    std::shared_ptr<RSNGRenderRippleMask> value = nullptr;
    RSNGRenderEffectHelper::CalculatePropTagHashImpl(hash, value);
    EXPECT_EQ(hash, 0);

    value = std::make_shared<RSNGRenderRippleMask>();
    RSNGRenderEffectHelper::CalculatePropTagHashImpl(hash, value);
    EXPECT_NE(hash, 0);
}

/**
 * @tc.name: CalculatePropTagHashImplRSNGRenderShapeBase
 * @tc.desc: test CalculatePropTagHashImpl(uint32_t& hash, std::shared_ptr<RSNGRenderShapeBase> value)
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderFilterBaseTest, CalculatePropTagHashImplRSNGRenderShapeBase, TestSize.Level1)
{
    uint32_t hash = 0;
    std::shared_ptr<RSNGRenderSDFRRectShape> value = nullptr;
    RSNGRenderEffectHelper::CalculatePropTagHashImpl(hash, value);
    EXPECT_EQ(hash, 0);

    value = std::make_shared<RSNGRenderSDFRRectShape>();
    RSNGRenderEffectHelper::CalculatePropTagHashImpl(hash, value);
    EXPECT_NE(hash, 0);
}

/**
 * @tc.name: CalculatePropTagHashImplVectorVector2F
 * @tc.desc: test CalculatePropTagHashImpl(uint32_t& hash, const VectorVector2F& value)
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderFilterBaseTest, CalculatePropTagHashImplVectorVector2F, TestSize.Level1)
{
    uint32_t hash = 0;
    std::vector<Vector2f> value = { {0.0f, 0.0f}, {1.0f, 1.0f}, {2.1f, 2.1f} };
    RSNGRenderEffectHelper::CalculatePropTagHashImpl(hash, value);
    EXPECT_NE(hash, 0);
}

static std::shared_ptr<Media::PixelMap> CreatePixelMap(int width, int height)
{
    Media::InitializationOptions opts;
    opts.size.width = width;
    opts.size.height = height;
    auto pixelmap = Media::PixelMap::Create(opts);
    auto address = const_cast<uint32_t*>(pixelmap->GetPixel32(0, 0));
    if (address == nullptr) {
        return nullptr;
    }
    Drawing::ImageInfo info { pixelmap->GetWidth(), pixelmap->GetHeight(), Drawing::ColorType::COLORTYPE_RGBA_8888,
        Drawing::AlphaType::ALPHATYPE_PREMUL };
    auto srfce = Drawing::Surface::MakeRasterDirect(info, address, pixelmap->GetRowBytes());
    if (srfce == nullptr) {
        return nullptr;
    }
    auto cnvs = srfce->GetCanvas();
    if (cnvs == nullptr) {
        return nullptr;
    }
    cnvs->Clear(Drawing::Color::COLOR_YELLOW);
    Drawing::Brush brush;
    brush.SetColor(Drawing::Color::COLOR_RED);
    int a = 4;
    int b = 2;
    cnvs->AttachBrush(brush);
    cnvs->DrawRect(Drawing::Rect(width / a, height / a, width / a + width / b, height / a + height / b));
    cnvs->DetachBrush();
    return pixelmap;
}

/**
 * @tc.name: CalculatePropTagHashImplPixelMap
 * @tc.desc: test CalculatePropTagHashImpl(uint32_t& hash, std::shared_ptr<Media::PixelMap> value)
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderFilterBaseTest, CalculatePropTagHashImplPixelMap, TestSize.Level1)
{
    uint32_t hash = 0;
    std::shared_ptr<Media::PixelMap> value = nullptr;
    RSNGRenderEffectHelper::CalculatePropTagHashImpl(hash, value);
    EXPECT_EQ(hash, 0);

    value = CreatePixelMap(80, 80);
    RSNGRenderEffectHelper::CalculatePropTagHashImpl(hash, value);
    EXPECT_NE(hash, 0);
}

/**
 * @tc.name: CalculatePropTagHashImplVectorFloat
 * @tc.desc: test CalculatePropTagHashImpl(uint32_t& hash, const std::vector<float>& value)
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderFilterBaseTest, CalculatePropTagHashImplVectorFloat, TestSize.Level1)
{
    uint32_t hash = 0;
    std::vector<float> value = {1.234f};
    RSNGRenderEffectHelper::CalculatePropTagHashImpl(hash, value);
    EXPECT_NE(hash, 0);
}

/**
 * @tc.name: SetRotationAngle
 * @tc.desc: test SetRotationAngle
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderFilterBaseTest, SetRotationAngle001, TestSize.Level1)
{
    auto head = RSNGRenderFilterBase::Create(RSNGEffectType::CONTENT_LIGHT);
    std::shared_ptr<RSNGRenderFilterBase> emptyHead = nullptr;
    const Vector3f rotationAngle = {1.0f, 0.0f, 0.0f};
    {
        RSNGRenderFilterHelper::SetRotationAngle(emptyHead, rotationAngle);
    }
    {
        head = RSNGRenderFilterBase::Create(RSNGEffectType::VARIABLE_RADIUS_BLUR);
        RSNGRenderFilterHelper::SetRotationAngle(head, rotationAngle);
    }
    {
        RSNGRenderFilterHelper::SetRotationAngle(emptyHead, rotationAngle);
    }
    {
        head = RSNGRenderFilterBase::Create(RSNGEffectType::CONTENT_LIGHT);
        RSNGRenderFilterHelper::SetRotationAngle(head, rotationAngle);
        while (head) {
            if (head->GetType() == RSNGEffectType::CONTENT_LIGHT) {
                auto contentLightShader = std::static_pointer_cast<RSNGRenderContentLightFilter>(head);
                auto val = contentLightShader->Getter<ContentLightRotationAngleRenderTag>();
                EXPECT_NE(val, nullptr);
                EXPECT_EQ(val->Get(), rotationAngle);
            }
            head = head->nextEffect_;
        }
    }
}

/**
 * @tc.name: CalcRect001
 * @tc.desc: test results of CalcRect
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderFilterBaseTest, CalcRect001, TestSize.Level1)
{
    auto filter = RSNGRenderFilterBase::Create(RSNGEffectType::FROSTED_GLASS);
    auto frostedGlassFilter = std::static_pointer_cast<RSNGRenderFrostedGlassFilter>(filter);
    Vector2f weightsEmboss = {1.0f, 0.0f};
    frostedGlassFilter->Setter<FrostedGlassWeightsEmbossRenderTag>(weightsEmboss);
    RectF bound(0.f, 0.f, 10.f, 10.f);
    EXPECT_EQ(RSNGRenderFilterHelper::CalcRect(frostedGlassFilter, bound, EffectRectType::SNAPSHOT), bound);

    weightsEmboss = {1.0f, 1.0f};
    frostedGlassFilter->Setter<FrostedGlassWeightsEmbossRenderTag>(weightsEmboss);
    EXPECT_EQ(RSNGRenderFilterHelper::CalcRect(frostedGlassFilter, bound, EffectRectType::SNAPSHOT), bound);

    auto filter1 = RSNGRenderFilterBase::Create(RSNGEffectType::FROSTED_GLASS_BLUR);
    auto frostedGlassBlurFilter = std::static_pointer_cast<RSNGRenderFrostedGlassBlurFilter>(filter1);
    float refractOutPx = 0.0f;
    frostedGlassBlurFilter->Setter<FrostedGlassBlurRefractOutPxRenderTag>(refractOutPx);
    EXPECT_EQ(RSNGRenderFilterHelper::CalcRect(frostedGlassBlurFilter, bound, EffectRectType::SNAPSHOT), bound);

    refractOutPx = 2.0f;
    frostedGlassBlurFilter->Setter<FrostedGlassBlurRefractOutPxRenderTag>(refractOutPx);
    EXPECT_NE(RSNGRenderFilterHelper::CalcRect(frostedGlassBlurFilter, bound, EffectRectType::SNAPSHOT), bound);
}

/**
 * @tc.name: GetDescriptionTest
 * @tc.desc: test results of GetDescription
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderFilterBaseTest, GetDescriptionTest001, TestSize.Level1)
{
    std::shared_ptr<RSNGRenderFilterBase> filter = nullptr;
    std::string filterString;
    RSNGRenderFilterHelper::GetDescription(filter, filterString);
    EXPECT_TRUE(filterString.empty());
 
    filter = RSNGRenderFilterBase::Create(RSNGEffectType::FROSTED_GLASS);
    filterString = "";
    RSNGRenderFilterHelper::GetDescription(filter, filterString);
    EXPECT_EQ(filterString, "FrostedGlass");
 
    filterString = "CompoundEffect";
    RSNGRenderFilterHelper::GetDescription(filter, filterString);
    EXPECT_EQ(filterString, "CompoundEffect FrostedGlass");
 
    auto filter2 = RSNGRenderFilterBase::Create(RSNGEffectType::FROSTED_GLASS_BLUR);
    filter->nextEffect_ = filter2;
    filterString = "";
    RSNGRenderFilterHelper::GetDescription(filter, filterString);
    EXPECT_EQ(filterString, "FrostedGlass-FrostedGlassBlur");
}

/**
 * @tc.name: CalcRect002
 * @tc.desc: test results of CalcRect
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderFilterBaseTest, CalcRect002, TestSize.Level1)
{
    RectF bound(0.f, 0.f, 10.f, 10.f);
    auto filter = RSNGRenderFilterBase::Create(RSNGEffectType::DISTORTION_COLLAPSE);
    auto distortionFilter = std::static_pointer_cast<RSNGRenderDistortionCollapseFilter>(filter);

    distortionFilter->Setter<DistortionCollapseLUCornerRenderTag>(Vector2f{0.0f, 0.0f});
    distortionFilter->Setter<DistortionCollapseRUCornerRenderTag>(Vector2f{1.0f, 0.0f});
    distortionFilter->Setter<DistortionCollapseRBCornerRenderTag>(Vector2f{1.0f, 1.0f});
    distortionFilter->Setter<DistortionCollapseLBCornerRenderTag>(Vector2f{0.0f, 1.0f});

    auto distortionParam = Vector4f{0.0f, 0.0f, 0.0f, 0.0f};
    distortionFilter->Setter<DistortionCollapseBarrelDistortionRenderTag>(distortionParam);
    auto result = RSNGRenderFilterHelper::CalcRect(distortionFilter, bound, EffectRectType::DRAW);
    EXPECT_FLOAT_EQ(result.GetLeft(), bound.GetLeft());
    EXPECT_FLOAT_EQ(result.GetTop(), bound.GetTop());
    EXPECT_FLOAT_EQ(result.GetWidth(), bound.GetWidth());
    EXPECT_FLOAT_EQ(result.GetHeight(), bound.GetHeight());

    distortionParam = Vector4f{1.0f, 1.0f, 1.0f, 1.0f};
    distortionFilter->Setter<DistortionCollapseBarrelDistortionRenderTag>(distortionParam);

    result = RSNGRenderFilterHelper::CalcRect(distortionFilter, bound, EffectRectType::DRAW);
    EXPECT_NE(result.GetLeft(), bound.GetLeft());
    EXPECT_NE(result.GetTop(), bound.GetTop());
    EXPECT_NE(result.GetWidth(), bound.GetWidth());
    EXPECT_NE(result.GetHeight(), bound.GetHeight());
}

/**
 * @tc.name: HasCustomRegion001
 * @tc.desc: Test HasCustomRegion with various filter types (lines 434, 442 coverage)
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderFilterBaseTest, HasCustomRegion001, TestSize.Level1)
{
    // Test with null filter
    std::shared_ptr<RSNGRenderFilterBase> filter = nullptr;
    EXPECT_FALSE(RSNGRenderFilterHelper::HasCustomRegion(filter));
    
    // Test with motion blur filter (no custom region)
    auto motionBlurFilter = std::make_shared<RSNGRenderMotionBlurFilter>();
    EXPECT_FALSE(RSNGRenderFilterHelper::HasCustomRegion(motionBlurFilter));
    
    // Test with filter chain (motion blur + edge light, both no custom region)
    auto filter1 = std::make_shared<RSNGRenderMotionBlurFilter>();
    auto filter2 = std::make_shared<RSNGRenderEdgeLightFilter>();
    filter1->nextEffect_ = filter2;
    EXPECT_FALSE(RSNGRenderFilterHelper::HasCustomRegion(filter1));
    
    // Test with FROSTED_GLASS filter (has getDrawRectLUT entry, line 434)
    auto frostedGlass = RSNGRenderFilterBase::Create(RSNGEffectType::FROSTED_GLASS);
    EXPECT_TRUE(RSNGRenderFilterHelper::HasCustomRegion(frostedGlass));
    
    // Test with FROSTED_GLASS_BLUR filter (excluded type, lines 434, 442)
    auto frostedGlassBlur = RSNGRenderFilterBase::Create(RSNGEffectType::FROSTED_GLASS_BLUR);
    EXPECT_FALSE(RSNGRenderFilterHelper::HasCustomRegion(frostedGlassBlur));
    
    // Test with DISTORTION_COLLAPSE filter (has getSnapshotRectLUT entry, line 442)
    auto distortion = RSNGRenderFilterBase::Create(RSNGEffectType::DISTORTION_COLLAPSE);
    EXPECT_TRUE(RSNGRenderFilterHelper::HasCustomRegion(distortion));
    
    // Test with MAGNIFIER filter (has getSnapshotRectLUT entry, line 442)
    auto magnifier = RSNGRenderFilterBase::Create(RSNGEffectType::MAGNIFIER);
    EXPECT_TRUE(RSNGRenderFilterHelper::HasCustomRegion(magnifier));
}

/**
 * @tc.name: CalcRectDrawRect001
 * @tc.desc: Test CalcRect with EffectRectType::DRAW and filter in getDrawRectLUT (line 386 coverage)
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderFilterBaseTest, CalcRectDrawRect001, TestSize.Level1)
{
    RectF bound(0.f, 0.f, 10.f, 10.f);
    
    // Test with DISTORTION_COLLAPSE filter (has draw rect in LUT at line 386)
    auto distortionFilter = RSNGRenderFilterBase::Create(RSNGEffectType::DISTORTION_COLLAPSE);
    auto distortionCast = std::static_pointer_cast<RSNGRenderDistortionCollapseFilter>(distortionFilter);
    distortionCast->Setter<DistortionCollapseLUCornerRenderTag>(Vector2f{0.0f, 0.0f});
    distortionCast->Setter<DistortionCollapseRUCornerRenderTag>(Vector2f{1.0f, 0.0f});
    distortionCast->Setter<DistortionCollapseRBCornerRenderTag>(Vector2f{1.0f, 1.0f});
    distortionCast->Setter<DistortionCollapseLBCornerRenderTag>(Vector2f{0.0f, 1.0f});
    distortionCast->Setter<DistortionCollapseBarrelDistortionRenderTag>(Vector4f{1.0f, 1.0f, 1.0f, 1.0f});
    
    auto result = RSNGRenderFilterHelper::CalcRect(distortionFilter, bound, EffectRectType::DRAW);
    // Should trigger iter != getDrawRectLUT.end() branch at line 386
    EXPECT_TRUE(result.GetWidth() != 0 || result.GetHeight() != 0);
}

/**
 * @tc.name: CalcRectFrostedGlassShape001
 * @tc.desc: Test CalcRect with FROSTED_GLASS filter and shape branches (line 212 coverage)
 * @tc.type: FUNC
 */
HWTEST_F(RSNGRenderFilterBaseTest, CalcRectFrostedGlassShape001, TestSize.Level1)
{
    RectF bound(0.f, 0.f, 100.f, 100.f);
    
    // Test with FROSTED_GLASS filter with nullptr shape (branch 1: shape == nullptr)
    auto frostedGlassFilter1 = RSNGRenderFilterBase::Create(RSNGEffectType::FROSTED_GLASS);
    auto frostedGlass1 = std::static_pointer_cast<RSNGRenderFrostedGlassFilter>(frostedGlassFilter1);
    frostedGlass1->Setter<FrostedGlassShapeRenderTag>(nullptr);
    frostedGlass1->Setter<FrostedGlassWeightsEmbossRenderTag>(Vector2f{1.0f, 1.0f});
    
    auto result1 = RSNGRenderFilterHelper::CalcRect(frostedGlassFilter1, bound, EffectRectType::DRAW);
    // When shape is nullptr, should return bound
    EXPECT_FLOAT_EQ(result1.GetLeft(), bound.GetLeft());
    EXPECT_FLOAT_EQ(result1.GetTop(), bound.GetTop());
    EXPECT_FLOAT_EQ(result1.GetWidth(), bound.GetWidth());
    EXPECT_FLOAT_EQ(result1.GetHeight(), bound.GetHeight());
    
    // Test with FROSTED_GLASS filter with empty shape transform (branch 2: shape != nullptr && empty)
    auto frostedGlassFilter2 = RSNGRenderFilterBase::Create(RSNGEffectType::FROSTED_GLASS);
    auto frostedGlass2 = std::static_pointer_cast<RSNGRenderFrostedGlassFilter>(frostedGlassFilter2);
    auto shape2 = std::make_shared<RSNGRenderSDFRRectShape>();
    frostedGlass2->Setter<FrostedGlassShapeRenderTag>(shape2);
    frostedGlass2->Setter<FrostedGlassWeightsEmbossRenderTag>(Vector2f{1.0f, 1.0f});
    
    auto result2 = RSNGRenderFilterHelper::CalcRect(frostedGlassFilter2, bound, EffectRectType::DRAW);
    // Shape's TransformDrawRect is empty, should be calculated
    EXPECT_TRUE(result2.GetWidth() > 0 || result2.GetHeight() > 0);
    
    // Test with FROSTED_GLASS filter with non-empty shape transform (branch 3: shape != nullptr && not empty)
    auto frostedGlassFilter3 = RSNGRenderFilterBase::Create(RSNGEffectType::FROSTED_GLASS);
    auto frostedGlass3 = std::static_pointer_cast<RSNGRenderFrostedGlassFilter>(frostedGlassFilter3);
    auto shape3 = std::make_shared<RSNGRenderSDFRRectShape>();
    // Manually set a non-empty transform draw rect
    RectF customRect(10.f, 10.f, 80.f, 80.f);
    shape3->transformDrawRect_ = customRect;
    frostedGlass3->Setter<FrostedGlassShapeRenderTag>(shape3);
    frostedGlass3->Setter<FrostedGlassWeightsEmbossRenderTag>(Vector2f{1.0f, 1.0f});
    
    auto result3 = RSNGRenderFilterHelper::CalcRect(frostedGlassFilter3, bound, EffectRectType::DRAW);
    // Shape's TransformDrawRect is not empty, should return the custom rect
    EXPECT_FLOAT_EQ(result3.GetLeft(), customRect.GetLeft());
    EXPECT_FLOAT_EQ(result3.GetTop(), customRect.GetTop());
    EXPECT_FLOAT_EQ(result3.GetWidth(), customRect.GetWidth());
    EXPECT_FLOAT_EQ(result3.GetHeight(), customRect.GetHeight());
}
} // namespace OHOS::Rosen