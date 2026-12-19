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

#include <cstdint>
#include <vector>

#include "gtest/gtest.h"

#include "draw/brush.h"
#include "draw/color.h"
#include "draw/surface.h"
#include "drawable/rs_effect_drawable_utils.h"
#include "drawable/rs_filter_drawable.h"
#include "drawable/rs_property_drawable_utils.h"
#include "drawable/rs_render_node_drawable_adapter.h"
#include "effect/rs_render_filter_base.h"
#include "effect/rs_render_shape_base.h"
#include "ge_visual_effect_container.h"
#include "ge_visual_effect_impl.h"
#include "modifier_ng/appearance/rs_behind_window_filter_render_modifier.h"
#include "pipeline/rs_effect_render_node.h"
#include "pipeline/rs_paint_filter_canvas.h"
#include "pipeline/rs_render_node.h"
#include "pipeline/rs_surface_render_node.h"
#include "platform/common/rs_system_properties.h"
#include "render/rs_drawing_filter.h"
#include "render/rs_path.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
class RSFilterDrawableTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

class ConcreteRSRenderNodeDrawableAdapter : public DrawableV2::RSRenderNodeDrawableAdapter {
public:
    explicit ConcreteRSRenderNodeDrawableAdapter(std::shared_ptr<const RSRenderNode> node)
        : RSRenderNodeDrawableAdapter(std::move(node))
    {}
    void Draw(Drawing::Canvas& canvas) {}
};

namespace DrawableV2 {
class MockFilterDrawable : public RSFilterDrawable {
public:
    std::shared_ptr<RSFilter> GetFilter(const RSRenderNode& node) const override
    {
        return node.GetRenderProperties().GetBackgroundFilter();
    }
    bool RenderWithDRM(Drawing::Canvas* canvas, const Drawing::Rect* rect) const override
    {
        return false;
    }
};
} // namespace DrawableV2

void RSFilterDrawableTest::SetUpTestCase() {}
void RSFilterDrawableTest::TearDownTestCase() {}
void RSFilterDrawableTest::SetUp() {}
void RSFilterDrawableTest::TearDown() {}

/**
 * @tc.name: RSFilterDrawable_FilterCacheEnable
 * @tc.desc: Test FilterCacheEnable
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSFilterDrawable_FilterCacheEnable, TestSize.Level1)
{
    // disable filter cache
    RSFilterCacheManager::SetFilterCacheEnabledByCCM(false);
    EXPECT_FALSE(RSFilterCacheManager::IsFilterCacheEnabled());
    auto drawable = std::make_shared<DrawableV2::MockFilterDrawable>();
    ASSERT_NE(drawable, nullptr);
    EXPECT_EQ(drawable->cacheManager_, nullptr);
    EXPECT_EQ(drawable->cachePlanner_, nullptr);

    auto node = std::make_shared<RSRenderNode>(1);
    std::shared_ptr<RSFilter> filter =
        std::make_shared<RSDrawingFilter>(std::make_shared<RSRenderFilterParaBase>());
    node->GetMutableRenderProperties().GetEffectProperties().SetBackgroundFilter(filter);
    drawable->OnUpdate(*node);
    drawable->OnSync();

    drawable->cachePlanner_ = std::make_unique<RSFilterCachePlanner>();
    drawable->OnSync();
    drawable->cacheManager_ = std::make_unique<RSFilterCacheManager>();
    drawable->OnSync();
    drawable->renderFilter_ = nullptr;
    EXPECT_FALSE(drawable->needSync_);
    drawable->OnSync();
    EXPECT_EQ(drawable->renderFilter_, nullptr);
    drawable->renderFilter_ = std::make_shared<RSFilter>();
    drawable->OnSync();
    drawable->renderFilter_ = std::make_shared<RSDrawingFilter>();
    EXPECT_FALSE(drawable->enableEDREffect_);
    drawable->OnSync();
    drawable->enableEDREffect_ = true;
    drawable->OnSync();

    // re-enable
    RSFilterCacheManager::SetFilterCacheEnabledByCCM(true);
}

/**
 * @tc.name: RSFilterDrawable_OnDraw
 * @tc.desc: Test RSFilterDrawable OnDraw
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSFilterDrawable_OnDraw, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::MockFilterDrawable>();
    ASSERT_NE(drawable, nullptr);
    Drawing::Canvas canvas;
    Drawing::Rect rect;
    drawable->renderIntersectWithDRM_ = true;
    drawable->OnDraw(&canvas, &rect);
    drawable->renderFilter_ = std::make_shared<RSDrawingFilter>();
    drawable->OnDraw(&canvas, &rect);
}

/**
 * @tc.name: RSFilterDrawable_CalcFilterRects
 * @tc.desc: Test RSFilterDrawable CalcFilterRects
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSFilterDrawable_CalcFilterRects, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::MockFilterDrawable>();
    ASSERT_NE(drawable, nullptr);

    Drawing::Rect rect = Drawing::Rect(-5.0f, -5.0f, 8.0f, 8.0f);
    Drawing::RectI snapshotRect;
    Drawing::RectI drawRect;
    drawable->CalcFilterRects(nullptr, &rect, snapshotRect, drawRect);

    Drawing::Canvas canvas;
    drawable->CalcFilterRects(&canvas, &rect, snapshotRect, drawRect);
}

/**
 * @tc.name: RSFilterDrawable_SetFilterGeometry
 * @tc.desc: Test RSFilterDrawable SetFilterGeometry
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSFilterDrawable_SetFilterGeometry, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::MockFilterDrawable>();
    ASSERT_NE(drawable, nullptr);

    Drawing::RectI snapshotRect;
    Drawing::RectI drawRect;
    drawable->SetFilterGeometry(nullptr, nullptr, snapshotRect, drawRect);

    Drawing::Canvas canvas;
    drawable->SetFilterGeometry(&canvas, nullptr, snapshotRect, drawRect);

    Drawing::Rect rect;
    EXPECT_EQ(drawable->renderFilter_, nullptr);
    drawable->SetFilterGeometry(&canvas, &rect, snapshotRect, drawRect);
    drawable->renderFilter_ = std::make_shared<RSDrawingFilter>();
    drawable->SetFilterGeometry(&canvas, &rect, snapshotRect, drawRect);

    auto drawingFilter = std::make_shared<RSDrawingFilter>();
    ASSERT_NE(drawingFilter, nullptr);
    drawingFilter->SetNGRenderFilter(RSNGRenderFilterBase::Create(RSNGEffectType::BLUR));
    drawingFilter->GenerateAndUpdateGEVisualEffect();
    drawable->renderFilter_ = drawingFilter;
    drawable->SetFilterGeometry(&canvas, &rect, snapshotRect, drawRect);
}

/**
 * @tc.name: RSFilterDrawable_RenderFilter
 * @tc.desc: Test RSFilterDrawable RenderFilter
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSFilterDrawable_RenderFilter, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::MockFilterDrawable>();
    ASSERT_NE(drawable, nullptr);

    Drawing::RectI snapshotRect;
    Drawing::RectI drawRect;
    drawable->RenderFilter(nullptr, nullptr, snapshotRect, drawRect);

    Drawing::Canvas canvas;
    drawable->RenderFilter(&canvas, nullptr, snapshotRect, drawRect);

    Drawing::Rect rect;
    drawable->RenderFilter(&canvas, &rect, snapshotRect, drawRect);
}

/**
 * @tc.name: RSFilterDrawable_CheckAndEnableEDR
 * @tc.desc: Test RSFilterDrawable CheckAndEnableEDR
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSFilterDrawable_CheckAndEnableEDR, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::MockFilterDrawable>();
    ASSERT_NE(drawable, nullptr);

    drawable->CheckAndEnableEDR(nullptr);
    EXPECT_FALSE(drawable->enableEDREffect_);

    std::shared_ptr<RSFilter> rsFilter = std::make_shared<RSFilter>();
    ASSERT_NE(rsFilter, nullptr);
    drawable->CheckAndEnableEDR(rsFilter);
    EXPECT_FALSE(drawable->enableEDREffect_);

    auto ngFilter = std::make_shared<RSNGRenderEdgeLightFilter>();
    ngFilter->Setter<EdgeLightColorRenderTag>(Vector4f(0.5f, 1.5f, 0.5f, 1.0f));
    auto drawingFilter = std::make_shared<RSDrawingFilter>();
    ASSERT_NE(drawingFilter, nullptr);
    drawingFilter->SetNGRenderFilter(ngFilter);
    drawable->CheckAndEnableEDR(drawingFilter);
    EXPECT_TRUE(drawable->enableEDREffect_);
}

/**
 * @tc.name: RSFilterDrawable_ReportBlur
 * @tc.desc: Test RSFilterDrawable ReportBlur
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSFilterDrawable_ReportBlur, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::MockFilterDrawable>();
    ASSERT_NE(drawable, nullptr);
    drawable->ReportBlur(nullptr, 0);
    Drawing::Rect rect;
    drawable->ReportBlur(&rect, 0);
}

/**
 * @tc.name: RSFilterDrawable_SetBlurIntersectWithDRM
 * @tc.desc: Test RSFilterDrawable SetBlurIntersectWithDRM
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSFilterDrawable_SetBlurIntersectWithDRM, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::MockFilterDrawable>();
    ASSERT_NE(drawable, nullptr);

    bool intersectWithDRM = true;
    bool isDark = true;
    drawable->SetBlurIntersectWithDRM(intersectWithDRM, isDark);
    EXPECT_EQ(intersectWithDRM, drawable->stagingIntersectWithDRM_);
    EXPECT_EQ(isDark, drawable->stagingIsDarkColorMode_);
}

/**
 * @tc.name: RSFilterDrawable_UpdateFilterRectInfo
 * @tc.desc: Test RSFilterDrawable UpdateFilterRectInfo
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSFilterDrawable_UpdateFilterRectInfo, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::MockFilterDrawable>();
    ASSERT_NE(drawable, nullptr);

    RectF emptyBound;
    drawable->UpdateFilterRectInfo(emptyBound, nullptr);

    std::shared_ptr<RSFilter> rsFilter = std::make_shared<RSFilter>();
    drawable->UpdateFilterRectInfo(emptyBound, rsFilter);

    auto renderFilter = RSNGRenderFilterBase::Create(RSNGEffectType::MAGNIFIER);
    auto magnifier = std::static_pointer_cast<RSNGRenderMagnifierFilter>(renderFilter);
    magnifier->Setter<MagnifierOffsetXRenderTag>(10.0f);
    magnifier->Setter<MagnifierOffsetYRenderTag>(10.0f);
    auto drawingFilter = std::make_shared<RSDrawingFilter>();
    drawingFilter->SetNGRenderFilter(renderFilter);
    RectF bound = RectF(0.0f, 0.0f, 100.0f, 100.0f);
    drawable->UpdateFilterRectInfo(bound, drawingFilter);
}

/**
 * @tc.name: RSFilterDrawable_CalVisibleRect
 * @tc.desc: Test RSFilterDrawable CalVisibleRect
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSFilterDrawable_CalVisibleRect, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::MockFilterDrawable>();
    ASSERT_NE(drawable, nullptr);

    Drawing::Matrix absMatrix;
    std::optional<RectI> nullClipRect = std::nullopt;
    RectF relativeRect = RectF(0.0f, 0.0f, 100.0f, 100.0f);

    drawable->stagingRelativeRectInfo_ = nullptr;
    drawable->CalVisibleRect(absMatrix, nullClipRect, relativeRect);

    drawable->stagingRelativeRectInfo_ = std::make_unique<DrawableV2::RSFilterDrawable::FilterRectInfo>();
    drawable->CalVisibleRect(absMatrix, nullClipRect, relativeRect);

    std::optional<RectI> clipRect = RectI(0, 0, 100, 100);
    drawable->CalVisibleRect(absMatrix, clipRect, relativeRect);
}

/**
 * @tc.name: RSFilterDrawable_GetVisibleRegion
 * @tc.desc: Test GetVisibleRegion for total, snapshot, draw and last visible region
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSFilterDrawable_GetVisibleRegion, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::MockFilterDrawable>();
    ASSERT_NE(drawable, nullptr);

    RectI defaultValue(0, 0, 50, 50);
    drawable->stagingVisibleRectInfo_ = nullptr;
    EXPECT_EQ(defaultValue, drawable->GetVisibleSnapshotRegion(defaultValue));
    EXPECT_EQ(defaultValue, drawable->GetVisibleDrawRegion(defaultValue));
    EXPECT_EQ(defaultValue, drawable->GetVisibleTotalRegion(defaultValue));

    RectI snapshotRect(0, 0, 100, 100);
    RectI drawRect(0, 0, 100, 100);
    RectI totalRect = snapshotRect.JoinRect(drawRect);

    drawable->stagingVisibleRectInfo_ = std::make_unique<DrawableV2::RSFilterDrawable::FilterVisibleRectInfo>();
    drawable->stagingVisibleRectInfo_->snapshotRect_ = snapshotRect;
    drawable->stagingVisibleRectInfo_->drawRect_ = drawRect;
    drawable->stagingVisibleRectInfo_->totalRect_ = totalRect;
    EXPECT_EQ(snapshotRect, drawable->GetVisibleSnapshotRegion(defaultValue));
    EXPECT_EQ(drawRect, drawable->GetVisibleDrawRegion(defaultValue));
    EXPECT_EQ(totalRect, drawable->GetVisibleTotalRegion(defaultValue));

    drawable->lastStagingVisibleRectInfo_ = nullptr;
    EXPECT_EQ(defaultValue, drawable->GetLastVisibleSnapshotRegion(defaultValue));
    EXPECT_EQ(defaultValue, drawable->GetLastVisibleDrawRegion(defaultValue));
    drawable->lastStagingVisibleRectInfo_ = std::move(drawable->stagingVisibleRectInfo_);
    EXPECT_EQ(snapshotRect, drawable->GetLastVisibleSnapshotRegion(defaultValue));
    EXPECT_EQ(drawRect, drawable->GetLastVisibleDrawRegion(defaultValue));
}

/**
 * @tc.name: RSFilterDrawable_MarkMethod
 * @tc.desc: Test RSFilterDrawable MarkMethod
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSFilterDrawable_MarkMethod, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::MockFilterDrawable>();
    ASSERT_NE(drawable, nullptr);

    ASSERT_NE(drawable->cachePlanner_, nullptr);
    auto cachePlanner = drawable->GetCachePlanner();
    ASSERT_NE(cachePlanner, nullptr);
    cachePlanner->MarkFilterRegionChanged();
    cachePlanner->MarkFilterBelowDirty();
    // Default filterCacheSizeThreshold is 400; 5000x5000 is safely a large area.
    cachePlanner->MarkFilterRegionIsLargeArea(5000, 5000);
    cachePlanner->MarkFilterForceUseCache(true);
    cachePlanner->MarkFilterForceClearCache();
    cachePlanner->MarkEffectNode();
    cachePlanner->MarkRotationChanged();
    cachePlanner->MarkForceClearCacheWithLastFrame();
    cachePlanner->ResolveCacheState();
    cachePlanner->MarkOffscreenAndCheckForceClearCache(INVALID_NODEID);
    cachePlanner->MarkAIBarCacheStatus(true);
    EXPECT_EQ(cachePlanner->GetFilterType(), RSFilter::NONE);
    cachePlanner->MarkAIBarForceReduceInterval(true);
    cachePlanner->MarkAIBarForceReduceInterval(false);

    drawable->cachePlanner_ = nullptr;
    EXPECT_EQ(drawable->GetCachePlanner(), nullptr);
}

/**
 * @tc.name: RSFilterDrawable_IsMethodCalledFromMain
 * @tc.desc: Test IsMethod which called from main thread
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSFilterDrawable_IsMethodCalledFromMain, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::MockFilterDrawable>();
    ASSERT_NE(drawable, nullptr);

    ASSERT_NE(drawable->cachePlanner_, nullptr);
    auto cachePlanner = drawable->GetCachePlanner();
    ASSERT_NE(cachePlanner, nullptr);
    cachePlanner->IsFilterCacheValid();
    cachePlanner->IsForceClearFilterCache();
    cachePlanner->IsForceUseFilterCache();
    cachePlanner->IsLastHpaeClearCache();
    cachePlanner->IsPendingPurge();
    cachePlanner->IsSkippingFrame();
    cachePlanner->IsAIBarFilter();
    cachePlanner->IsDrawLargeAreaBlur();
    cachePlanner->IsDrawLargeAreaBlurPrecisely();
}

/**
 * @tc.name: RSFilterDrawable_IsMethodCalledFromRender
 * @tc.desc: Test IsMethod which called from render thread
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSFilterDrawable_IsMethodCalledFromRender, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::MockFilterDrawable>();
    ASSERT_NE(drawable, nullptr);

    auto cacheManager = drawable->GetCacheManager();
    ASSERT_NE(cacheManager, nullptr);
    EXPECT_FALSE(cacheManager->IsFilterCacheValidForOcclusion());
    EXPECT_FALSE(cacheManager->IsFilterCacheValidForPartialRender());
}

/**
 * @tc.name: RSFilterDrawable_GetFilterCachedRegion
 * @tc.desc: Test RSFilterDrawable GetFilterCachedRegion
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSFilterDrawable_GetFilterCachedRegion, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::MockFilterDrawable>();
    ASSERT_NE(drawable, nullptr);

    auto cacheManager = drawable->GetCacheManager();
    ASSERT_NE(cacheManager, nullptr);
    EXPECT_EQ(cacheManager->GetCachedImageRegion(), RectI());

    drawable->cacheManager_ = nullptr;
    // Null cache manager must be observable through the accessor instead of being dereferenced.
    EXPECT_EQ(drawable->GetCacheManager(), nullptr);
}

/**
 * @tc.name: RSFilterDrawable_UpdateNodeFilterRateToCacheManager
 * @tc.desc: test SetNodeFilterApsRate and SetNodeFilterAppRate via GetCachePlanner without cache manager
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSFilterDrawable_UpdateNodeFilterRateToCacheManager, TestSize.Level1)
{
    auto filterDrawable = std::make_shared<DrawableV2::MockFilterDrawable>();
    ASSERT_NE(filterDrawable, nullptr);
    filterDrawable->cachePlanner_ = nullptr;
    // null cache planner must be observable through the accessor instead of being dereferenced
    EXPECT_EQ(filterDrawable->GetCachePlanner(), nullptr);

    filterDrawable->cachePlanner_ = std::make_unique<RSFilterCachePlanner>();
    auto* cachePlanner = filterDrawable->GetCachePlanner();
    ASSERT_NE(cachePlanner, nullptr);
    cachePlanner->SetNodeFilterApsRate(30);
    EXPECT_EQ(filterDrawable->cachePlanner_->skipFrameController_.nodeFilterApsRate_, 30);
    cachePlanner->SetNodeFilterAppRate(60);
    EXPECT_EQ(filterDrawable->cachePlanner_->skipFrameController_.nodeFilterAppRate_, 60);
}

/**
 * @tc.name: RSFilterDrawable_GetRelativeRect
 * @tc.desc: Test RSFilterDrawable GetRelativeRect
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSFilterDrawable_GetRelativeRect, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::MockFilterDrawable>();
    ASSERT_NE(drawable, nullptr);

    RectF defaultValue(0, 0, 50, 50);
    EXPECT_EQ(defaultValue, drawable->GetRelativeRect(nullptr, EffectRectType::TOTAL, defaultValue));

    std::unique_ptr<DrawableV2::RSFilterDrawable::FilterRectInfo> rectInfo =
        std::make_unique<DrawableV2::RSFilterDrawable::FilterRectInfo>();
    RectF snapshotRect = RectF(0, 0, 100, 100);
    RectF drawRect = RectF(0, 0, 100, 100);
    RectF totalRect = drawRect.JoinRect(snapshotRect);
    rectInfo->snapshotRect_ = snapshotRect;
    rectInfo->drawRect_ = drawRect;
    EXPECT_EQ(snapshotRect, drawable->GetRelativeRect(rectInfo, EffectRectType::SNAPSHOT, defaultValue));
    EXPECT_EQ(drawRect, drawable->GetRelativeRect(rectInfo, EffectRectType::DRAW, defaultValue));
    EXPECT_EQ(totalRect, drawable->GetRelativeRect(rectInfo, EffectRectType::TOTAL, defaultValue));
    EXPECT_EQ(defaultValue, drawable->GetRelativeRect(rectInfo, static_cast<EffectRectType>(3), defaultValue));
}

/**
 * @tc.name: RSFilterDrawable_GetClipBound
 * @tc.desc: Test RSFilterDrawable GetClipBound
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSFilterDrawable_GetClipBound, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::MockFilterDrawable>();
    ASSERT_NE(drawable, nullptr);
    Drawing::Canvas canvas1(400, 400);
    canvas1.ClipRect(Drawing::Rect(10, 10, 100, 100));
    EXPECT_EQ(Drawing::Rect(10, 10, 100, 100), drawable->GetClipBound(canvas1));

    Drawing::Canvas canvas2(400, 400);
    Drawing::Matrix matrix;
    matrix.Scale(2.0, 2.0, 0, 0);
    canvas2.ConcatMatrix(matrix);
    canvas2.ClipRect(Drawing::Rect(10, 10, 50, 50));
    EXPECT_EQ(Drawing::Rect(20, 20, 100, 100), drawable->GetClipBound(canvas2));
}

/**
 * @tc.name: RSFilterDrawable_GetAbsRenderEffectRect
 * @tc.desc: Test RSFilterDrawable GetAbsRenderEffectRect
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSFilterDrawable_GetAbsRenderEffectRect, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::MockFilterDrawable>();
    ASSERT_NE(drawable, nullptr);
    drawable->renderRelativeRectInfo_ = nullptr;

    Drawing::Canvas canvas(400, 400);
    Drawing::RectI clipBound(0, 0, 400, 400);
    RectF noIntersectBound(500.0f, 500.0f, 100.0f, 100.0f);
    RectF intersectBound(300.0f, 300.0f, 200.0f, 200.0f);
    EXPECT_EQ(Drawing::RectI(),
        drawable->GetAbsRenderEffectRect(canvas, EffectRectType::SNAPSHOT, noIntersectBound, clipBound));
    EXPECT_EQ(Drawing::RectI(300, 300, 400, 400),
        drawable->GetAbsRenderEffectRect(canvas, EffectRectType::SNAPSHOT, intersectBound, clipBound));

    RectF bound(10.0f, 10.0f, 100.0f, 100.0f);
    EXPECT_EQ(Drawing::RectI(10, 10, 110, 110),
        drawable->GetAbsRenderEffectRect(canvas, EffectRectType::SNAPSHOT, bound, clipBound));
    EXPECT_EQ(Drawing::RectI(10, 10, 110, 110),
        drawable->GetAbsRenderEffectRect(canvas, EffectRectType::DRAW, bound, clipBound));

    drawable->renderRelativeRectInfo_ = std::make_unique<DrawableV2::RSFilterDrawable::FilterRectInfo>();
    drawable->renderRelativeRectInfo_->snapshotRect_ = RectF(0.0f, 0.0f, 50.0f, 50.0f);
    drawable->renderRelativeRectInfo_->drawRect_ = RectF(20.0f, 20.0f, 80.0f, 80.0f);
    EXPECT_EQ(Drawing::RectI(0, 0, 50, 50),
        drawable->GetAbsRenderEffectRect(canvas, EffectRectType::SNAPSHOT, bound, clipBound));
    EXPECT_EQ(Drawing::RectI(20, 20, 100, 100),
        drawable->GetAbsRenderEffectRect(canvas, EffectRectType::DRAW, bound, clipBound));
}

/**
 * @tc.name: RSBackgroundFilterDrawable_OnGenerate
 * @tc.desc: Test RSBackgroundFilterDrawable OnGenerate
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSBackgroundFilterDrawable_OnGenerate, TestSize.Level1)
{
    std::shared_ptr<RSFilter> backgroundFilter =
        std::make_shared<RSDrawingFilter>(std::make_shared<RSRenderFilterParaBase>());

    auto effectNode = std::make_shared<RSEffectRenderNode>(1);
    std::shared_ptr<RSDrawable> bgeDrawable = DrawableV2::RSBackgroundFilterDrawable::OnGenerate(*effectNode);
    EXPECT_EQ(bgeDrawable, nullptr);
    effectNode->GetMutableRenderProperties().GetEffectProperties().SetBackgroundFilter(backgroundFilter);
    bgeDrawable = DrawableV2::RSBackgroundFilterDrawable::OnGenerate(*effectNode);
    EXPECT_NE(bgeDrawable, nullptr);

    auto node = std::make_shared<RSRenderNode>(2);
    std::shared_ptr<RSDrawable> bgfDrawable = DrawableV2::RSBackgroundFilterDrawable::OnGenerate(*node);
    EXPECT_EQ(bgfDrawable, nullptr);
    node->GetMutableRenderProperties().GetEffectProperties().SetBackgroundFilter(backgroundFilter);
    bgfDrawable = DrawableV2::RSBackgroundFilterDrawable::OnGenerate(*node);
    EXPECT_NE(bgfDrawable, nullptr);
}

/**
 * @tc.name: RSBackgroundFilterDrawable_OnUpdate
 * @tc.desc: Test RSBackgroundFilterDrawable OnUpdate
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSBackgroundFilterDrawable_OnUpdate, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    ASSERT_NE(drawable, nullptr);

    auto rsContext = std::make_shared<RSContext>();
    auto surfaceNode = std::make_shared<RSSurfaceRenderNode>(0, rsContext);

    EXPECT_FALSE(surfaceNode->NeedDrawBehindWindow());
    drawable->OnUpdate(*surfaceNode);
    EXPECT_FALSE(drawable->stagingNeedDrawBehindWindow_);

    auto modifier = std::make_shared<ModifierNG::RSBehindWindowFilterRenderModifier>();
    surfaceNode->AddModifier(modifier);
    surfaceNode->AddChildBlurBehindWindow(1);
    EXPECT_TRUE(surfaceNode->NeedDrawBehindWindow());
    drawable->OnUpdate(*surfaceNode);
    EXPECT_TRUE(drawable->stagingNeedDrawBehindWindow_);


    std::shared_ptr<RSFilter> backgroundFilter =
        std::make_shared<RSDrawingFilter>(std::make_shared<RSRenderFilterParaBase>());
    surfaceNode->GetMutableRenderProperties().GetEffectProperties().SetBackgroundFilter(backgroundFilter);
    drawable->OnUpdate(*surfaceNode);
    EXPECT_FALSE(drawable->stagingNeedDrawBehindWindow_);
}

/**
 * @tc.name: RSBackgroundFilterDrawable_OnFilterUpdated
 * @tc.desc: Test RSBackgroundFilterDrawable OnFilterUpdated
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSBackgroundFilterDrawable_OnFilterUpdated, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    ASSERT_NE(drawable, nullptr);
    auto node = std::make_shared<RSRenderNode>(2);
    drawable->OnFilterUpdated(*node, nullptr);
    auto rsFilter = std::make_shared<RSFilter>();
    drawable->OnFilterUpdated(*node, rsFilter);
    auto drawingFilter = std::make_shared<RSDrawingFilter>();
    drawable->OnFilterUpdated(*node, drawingFilter);
}

/**
 * @tc.name: RSBackgroundFilterDrawable_OnSync
 * @tc.desc: Test RSBackgroundFilterDrawable OnSync
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSBackgroundFilterDrawable_OnSync, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    ASSERT_NE(drawable, nullptr);
    EXPECT_FALSE(drawable->needSync_);
    drawable->OnSync();

    drawable->stagingNeedDrawBehindWindow_ = true;
    drawable->stagingDrawBehindWindowRegion_ = RectI(0, 0, 100, 100);
    drawable->needSync_ = true;
    drawable->OnSync();
    EXPECT_TRUE(drawable->needDrawBehindWindow_);
    EXPECT_EQ(drawable->drawBehindWindowRegion_, RectI(0, 0, 100, 100));

    drawable->needSync_ = true;
    drawable->renderFilter_ = std::make_shared<RSFilter>();
    drawable->OnSync();

    drawable->needSync_ = true;
    drawable->renderFilter_ = std::make_shared<RSDrawingFilter>();
    drawable->OnSync();

    drawable->needSync_ = true;
    drawable->enableEDREffect_ = true;
    drawable->OnSync();
}

/**
 * @tc.name: RSBackgroundFilterDrawable_OnDraw
 * @tc.desc: Test RSBackgroundFilterDrawable OnDraw
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSBackgroundFilterDrawable_OnDraw, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    ASSERT_NE(drawable, nullptr);
    EXPECT_FALSE(drawable->needDrawBehindWindow_);
    EXPECT_FALSE(drawable->renderIntersectWithDRM_);

    drawable->OnDraw(nullptr, nullptr);
    Drawing::Canvas canvas;
    drawable->OnDraw(&canvas, nullptr);
    Drawing::Rect rect;
    drawable->OnDraw(&canvas, &rect);

    drawable->needDrawBehindWindow_ = true;
    drawable->OnDraw(&canvas, &rect);
    drawable->needDrawBehindWindow_ = false;
    drawable->renderIntersectWithDRM_ = true;
    drawable->OnDraw(&canvas, &rect);
    drawable->renderFilter_ = std::make_shared<RSDrawingFilter>();
    drawable->OnDraw(&canvas, &rect);
}

/**
 * @tc.name: RSBackgroundFilterDrawable_GetBehindWindowFilter
 * @tc.desc: Test RSBackgroundFilterDrawable GetBehindWindowFilter
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSBackgroundFilterDrawable_GetBehindWindowFilter, TestSize.Level1)
{
    // no modifier -> nullptr
    auto nodeWithoutModifier = std::make_shared<RSRenderNode>(1);
    EXPECT_EQ(DrawableV2::RSBackgroundFilterDrawable::GetBehindWindowFilter(*nodeWithoutModifier), nullptr);

    // modifier without properties -> filter generated with default values
    auto nodeWithoutProperty = std::make_shared<RSRenderNode>(2);
    auto emptyModifier = std::make_shared<ModifierNG::RSBehindWindowFilterRenderModifier>();
    nodeWithoutProperty->AddModifier(emptyModifier);
    EXPECT_NE(DrawableV2::RSBackgroundFilterDrawable::GetBehindWindowFilter(*nodeWithoutProperty), nullptr);

    // modifier with partial properties -> filter generated, missing properties fall back to defaults
    auto nodeWithPartialProperty = std::make_shared<RSRenderNode>(3);
    auto partialModifier = std::make_shared<ModifierNG::RSBehindWindowFilterRenderModifier>();
    partialModifier->AttachProperty(ModifierNG::RSPropertyType::BEHIND_WINDOW_FILTER_RADIUS,
        std::make_shared<RSRenderProperty<float>>(10.f, 0));
    nodeWithPartialProperty->AddModifier(partialModifier);
    EXPECT_NE(DrawableV2::RSBackgroundFilterDrawable::GetBehindWindowFilter(*nodeWithPartialProperty), nullptr);

    // modifier with all properties -> filter generated
    auto nodeWithFullProperty = std::make_shared<RSRenderNode>(4);
    auto modifier = std::make_shared<ModifierNG::RSBehindWindowFilterRenderModifier>();
    modifier->AttachProperty(ModifierNG::RSPropertyType::BEHIND_WINDOW_FILTER_RADIUS,
        std::make_shared<RSRenderProperty<float>>(20.f, 0));
    modifier->AttachProperty(ModifierNG::RSPropertyType::BEHIND_WINDOW_FILTER_SATURATION,
        std::make_shared<RSRenderProperty<float>>(0.8f, 0));
    modifier->AttachProperty(ModifierNG::RSPropertyType::BEHIND_WINDOW_FILTER_BRIGHTNESS,
        std::make_shared<RSRenderProperty<float>>(1.2f, 0));
    modifier->AttachProperty(ModifierNG::RSPropertyType::BEHIND_WINDOW_FILTER_MASK_COLOR,
        std::make_shared<RSRenderProperty<RSColor>>(RSColor(255, 255, 255), 0));
    nodeWithFullProperty->AddModifier(modifier);
    auto filter = DrawableV2::RSBackgroundFilterDrawable::GetBehindWindowFilter(*nodeWithFullProperty);
    EXPECT_NE(filter, nullptr);
}

/**
 * @tc.name: RSBackgroundFilterDrawable_GetBehindWindowFilterProperty
 * @tc.desc: Test RSBackgroundFilterDrawable GetBehindWindowFilterProperty
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSBackgroundFilterDrawable_GetBehindWindowFilterProperty, TestSize.Level1)
{
    // node without modifier -> false and default value kept
    auto plainNode = std::make_shared<RSRenderNode>(1);
    float radius = 10.f;
    EXPECT_FALSE(DrawableV2::RSBackgroundFilterDrawable::GetBehindWindowFilterProperty(
        *plainNode, ModifierNG::RSPropertyType::BEHIND_WINDOW_FILTER_RADIUS, radius));
    EXPECT_EQ(radius, 10.f);

    // node with modifier but property missing -> true and value reset to default T()
    auto modifier = std::make_shared<ModifierNG::RSBehindWindowFilterRenderModifier>();
    auto nodeWithModifier = std::make_shared<RSRenderNode>(2);
    nodeWithModifier->AddModifier(modifier);
    float saturation = 2.f;
    EXPECT_TRUE(DrawableV2::RSBackgroundFilterDrawable::GetBehindWindowFilterProperty(
        *nodeWithModifier, ModifierNG::RSPropertyType::BEHIND_WINDOW_FILTER_SATURATION, saturation));
    EXPECT_EQ(saturation, 0.f);

    // node with modifier and attached properties -> true and value fetched, one call per property type
    auto nodeWithProperties = std::make_shared<RSRenderNode>(3);
    auto propertyModifier = std::make_shared<ModifierNG::RSBehindWindowFilterRenderModifier>();
    propertyModifier->AttachProperty(ModifierNG::RSPropertyType::BEHIND_WINDOW_FILTER_RADIUS,
        std::make_shared<RSRenderProperty<float>>(20.f, 0));
    propertyModifier->AttachProperty(ModifierNG::RSPropertyType::BEHIND_WINDOW_FILTER_MASK_COLOR,
        std::make_shared<RSRenderProperty<RSColor>>(RSColor(11, 22, 33, 255), 0));
    nodeWithProperties->AddModifier(propertyModifier);

    float propertyRadius = 0.f;
    EXPECT_TRUE(DrawableV2::RSBackgroundFilterDrawable::GetBehindWindowFilterProperty(
        *nodeWithProperties, ModifierNG::RSPropertyType::BEHIND_WINDOW_FILTER_RADIUS, propertyRadius));
    EXPECT_EQ(propertyRadius, 20.f);

    RSColor maskColor;
    EXPECT_TRUE(DrawableV2::RSBackgroundFilterDrawable::GetBehindWindowFilterProperty(
        *nodeWithProperties, ModifierNG::RSPropertyType::BEHIND_WINDOW_FILTER_MASK_COLOR, maskColor));
    EXPECT_EQ(maskColor.GetRed(), 11);
    EXPECT_EQ(maskColor.GetGreen(), 22);
    EXPECT_EQ(maskColor.GetBlue(), 33);
    EXPECT_EQ(maskColor.GetAlpha(), 255);
}

/**
 * @tc.name: RSBackgroundFilterDrawable_DrawBehindWindow
 * @tc.desc: Test RSBackgroundFilterDrawable DrawBehindWindow
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSBackgroundFilterDrawable_DrawBehindWindow, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    ASSERT_NE(drawable, nullptr);
    drawable->needDrawBehindWindow_ = true;
    drawable->drawBehindWindowRegion_ = RectI(0, 0, 10, 10);
    drawable->renderNodeId_ = 1;
    drawable->renderFilter_ = std::make_shared<RSDrawingFilter>(std::make_shared<RSRenderFilterParaBase>());
    drawable->cacheManager_ = nullptr;
    DrawableV2::RSEffectDrawableUtils::GetAndResetBlurCnt();

    drawable->OnDraw(nullptr, nullptr);
    EXPECT_EQ(DrawableV2::RSEffectDrawableUtils::GetAndResetBlurCnt(), 0);

    // rect is nullptr -> early return, no blur is counted.
    Drawing::Canvas plainCanvas;
    drawable->OnDraw(&plainCanvas, nullptr);
    EXPECT_EQ(DrawableV2::RSEffectDrawableUtils::GetAndResetBlurCnt(), 0);

    // canvas has no surface -> early return, no blur is counted.
    Drawing::Rect rect(0.0f, 0.0f, 10.0f, 10.0f);
    drawable->OnDraw(&plainCanvas, &rect);
    EXPECT_EQ(DrawableV2::RSEffectDrawableUtils::GetAndResetBlurCnt(), 0);

    auto surface = Drawing::Surface::MakeRasterN32Premul(10, 10);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas paintFilterCanvas(surface.get());

    // window freeze capture -> early return, no cache data and no blur.
    paintFilterCanvas.SetIsWindowFreezeCapture(true);
    drawable->OnDraw(&paintFilterCanvas, &rect);
    EXPECT_EQ(paintFilterCanvas.GetCacheBehindWindowData(), nullptr);
    EXPECT_EQ(DrawableV2::RSEffectDrawableUtils::GetAndResetBlurCnt(), 0);

    // drawing cache -> cache behind window data is recorded and no blur is counted.
    paintFilterCanvas.SetIsWindowFreezeCapture(false);
    paintFilterCanvas.SetIsDrawingCache(true);
    drawable->OnDraw(&paintFilterCanvas, &rect);
    auto cacheData = paintFilterCanvas.GetCacheBehindWindowData();
    ASSERT_NE(cacheData, nullptr);
    EXPECT_EQ(cacheData->filter_, drawable->renderFilter_);
    EXPECT_EQ(cacheData->rect_, Drawing::Rect(0.0f, 0.0f, 10.0f, 10.0f));
    EXPECT_EQ(DrawableV2::RSEffectDrawableUtils::GetAndResetBlurCnt(), 0);

    // normal path -> background effect is drawn and behind window data is produced.
    paintFilterCanvas.SetIsDrawingCache(false);
    drawable->OnDraw(&paintFilterCanvas, &rect);
    EXPECT_NE(paintFilterCanvas.GetBehindWindowData(), nullptr);
    EXPECT_GT(DrawableV2::RSEffectDrawableUtils::GetAndResetBlurCnt(), 0);
}

/**
 * @tc.name: RSBackgroundFilterDrawable_RenderWithDRM
 * @tc.desc: Test RSBackgroundFilterDrawable RenderWithDRM
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSBackgroundFilterDrawable_RenderWithDRM, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    ASSERT_NE(drawable, nullptr);

    EXPECT_FALSE(drawable->RenderWithDRM(nullptr, nullptr));
    Drawing::Canvas canvas;
    EXPECT_TRUE(drawable->RenderWithDRM(&canvas, nullptr));
    Drawing::Rect rect;
    EXPECT_TRUE(drawable->RenderWithDRM(&canvas, &rect));
}

/**
 * @tc.name: RSBackgroundFilterDrawable_GetAbsRenderEffectRect
 * @tc.desc: Test RSBackgroundFilterDrawable GetAbsRenderEffectRect
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSBackgroundFilterDrawable_GetAbsRenderEffectRect, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::RSBackgroundFilterDrawable>();
    ASSERT_NE(drawable, nullptr);

    Drawing::Canvas canvas(400, 400);
    Drawing::RectI clipBound(0, 0, 400, 400);
    RectF bound(300.0f, 300.0f, 200.0f, 200.0f);
    drawable->renderRelativeRectInfo_ = nullptr;
    EXPECT_EQ(clipBound,
        drawable->GetAbsRenderEffectRect(canvas, EffectRectType::SNAPSHOT, bound, clipBound));
    drawable->renderRelativeRectInfo_ = std::make_unique<DrawableV2::RSFilterDrawable::FilterRectInfo>();
    drawable->GetAbsRenderEffectRect(canvas, EffectRectType::SNAPSHOT, bound, clipBound);
}

/**
 * @tc.name: RSBackgroundEffectDrawable_OnFilterUpdated
 * @tc.desc: Test RSBackgroundEffectDrawable OnFilterUpdated
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSBackgroundEffectDrawable_OnFilterUpdated, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::RSBackgroundEffectDrawable>();
    ASSERT_NE(drawable, nullptr);
    auto node = std::make_shared<RSRenderNode>(1);
    drawable->OnFilterUpdated(*node, nullptr);
    auto filter = std::make_shared<RSDrawingFilter>(std::make_shared<RSRenderFilterParaBase>());
    filter->renderFilter_ = RSNGRenderFilterBase::Create(RSNGEffectType::BLUR);
    node->GetMutableRenderProperties().GetEffectProperties().SetBackgroundFilter(filter);
    drawable->OnFilterUpdated(*node, filter);
    filter->renderFilter_ = RSNGRenderFilterBase::Create(RSNGEffectType::FROSTED_GLASS_BLUR);
    node->GetMutableRenderProperties().GetEffectProperties().SetBackgroundFilter(filter);
    drawable->OnFilterUpdated(*node, filter);
}

/**
 * @tc.name: RSBackgroundEffectDrawable_RenderFilter
 * @tc.desc: Test RSBackgroundEffectDrawable RenderFilter
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSBackgroundEffectDrawable_RenderFilter, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::RSBackgroundEffectDrawable>();
    ASSERT_NE(drawable, nullptr);
    Drawing::Canvas canvas;
    Drawing::Rect rect;
    Drawing::RectI snapshotRect;
    Drawing::RectI drawRect;
    drawable->RenderFilter(nullptr, &rect, snapshotRect, drawRect);
    EXPECT_TRUE(snapshotRect.IsEmpty());
    drawable->RenderFilter(&canvas, &rect, snapshotRect, drawRect);
    snapshotRect = Drawing::RectI(0, 0, 100, 100);
    EXPECT_FALSE(snapshotRect.IsEmpty());
    drawable->RenderFilter(&canvas, &rect, snapshotRect, drawRect);
}

/**
 * @tc.name: RSBackgroundEffectDrawable_RenderWithDRM
 * @tc.desc: Test RSBackgroundEffectDrawable RenderWithDRM
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSBackgroundEffectDrawable_RenderWithDRM, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::RSBackgroundEffectDrawable>();
    ASSERT_NE(drawable, nullptr);

    EXPECT_FALSE(drawable->RenderWithDRM(nullptr, nullptr));
    Drawing::Canvas canvas;
    EXPECT_FALSE(drawable->RenderWithDRM(&canvas, nullptr));
    Drawing::Rect rect;
    EXPECT_FALSE(drawable->RenderWithDRM(&canvas, &rect));
}

/**
 * @tc.name: RSBackgroundEffectDrawable_SetFilterGeometry
 * @tc.desc: Test RSBackgroundEffectDrawable SetFilterGeometry
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSBackgroundEffectDrawable_SetFilterGeometry, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::RSBackgroundEffectDrawable>();
    ASSERT_NE(drawable, nullptr);

    Drawing::RectI snapshotRect;
    Drawing::RectI drawRect;
    drawable->SetFilterGeometry(nullptr, nullptr, snapshotRect, drawRect);

    Drawing::Canvas canvas;
    drawable->SetFilterGeometry(&canvas, nullptr, snapshotRect, drawRect);

    Drawing::Rect rect;
    EXPECT_EQ(drawable->renderFilter_, nullptr);
    drawable->SetFilterGeometry(&canvas, &rect, snapshotRect, drawRect);
    drawable->renderFilter_ = std::make_shared<RSDrawingFilter>();
    drawable->SetFilterGeometry(&canvas, &rect, snapshotRect, drawRect);
}

/**
 * @tc.name: RSBackgroundEffectDrawable_GetClipBound
 * @tc.desc: Test RSBackgroundEffectDrawable GetClipBound
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSBackgroundEffectDrawable_GetClipBound, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::RSBackgroundEffectDrawable>();
    ASSERT_NE(drawable, nullptr);

    Drawing::Canvas plainCanvas;
    auto clipBound = drawable->GetClipBound(plainCanvas);
    EXPECT_TRUE(clipBound.IsEmpty());

    auto surface = Drawing::Surface::MakeRasterN32Premul(10, 10);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas paintFilterCanvas(surface.get());

    paintFilterCanvas.SetFilterClipBounds(Drawing::RectI(0, 0, 5, 5));
    clipBound = drawable->GetClipBound(paintFilterCanvas);
    EXPECT_EQ(clipBound, Drawing::RectI(0, 0, 10, 10));

    drawable->renderRelativeRectInfo_ = std::make_unique<DrawableV2::RSFilterDrawable::FilterRectInfo>();
    paintFilterCanvas.SetFilterClipBounds(Drawing::RectI());
    clipBound = drawable->GetClipBound(paintFilterCanvas);
    EXPECT_EQ(clipBound, Drawing::RectI(0, 0, 10, 10));

    paintFilterCanvas.SetFilterClipBounds(Drawing::RectI(1, 1, 5, 5));
    clipBound = drawable->GetClipBound(paintFilterCanvas);
    EXPECT_EQ(clipBound, Drawing::RectI(1, 1, 5, 5));
}

/**
 * @tc.name: RSMaterialFilterDrawable_OnGenerate
 * @tc.desc: Test RSMaterialFilterDrawable OnGenerate
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSMaterialFilterDrawable_OnGenerate, TestSize.Level1)
{
    auto node = std::make_shared<RSRenderNode>(1);
    std::shared_ptr<RSFilter> filter =
        std::make_shared<RSDrawingFilter>(std::make_shared<RSRenderFilterParaBase>());
    std::shared_ptr<RSDrawable> mtfDrawable = DrawableV2::RSMaterialFilterDrawable::OnGenerate(*node);
    EXPECT_EQ(mtfDrawable, nullptr);
    node->GetMutableRenderProperties().GetEffectProperties().SetMaterialFilter(filter);
    mtfDrawable = DrawableV2::RSMaterialFilterDrawable::OnGenerate(*node);
    EXPECT_NE(mtfDrawable, nullptr);
}

/**
 * @tc.name: RSMaterialFilterDrawable_OnUpdate
 * @tc.desc: Test RSMaterialFilterDrawable OnUpdate
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSMaterialFilterDrawable_OnUpdate, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::RSMaterialFilterDrawable>();
    ASSERT_NE(drawable, nullptr);

    auto node = std::make_shared<RSRenderNode>(1);
    drawable->OnUpdate(*node);
    EXPECT_FALSE(drawable->stagingEmptyShape_);
    EXPECT_EQ(drawable->stagingClipPath_, nullptr);

    auto sdfShape = RSNGRenderShapeBase::Create(RSNGEffectType::SDF_EMPTY_SHAPE);
    node->GetMutableRenderProperties().SetSDFShape(sdfShape);
    Drawing::Path drawingPath;
    drawingPath.AddRect(0, 0, 100, 100);
    node->GetMutableRenderProperties().SetClipBounds(RSPath::CreateRSPath(drawingPath));

    drawable->OnUpdate(*node);
    EXPECT_TRUE(drawable->stagingEmptyShape_);
    EXPECT_NE(drawable->stagingClipPath_, nullptr);
}

/**
 * @tc.name: RSMaterialFilterDrawable_OnSync
 * @tc.desc: Test RSMaterialFilterDrawable OnSync
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSMaterialFilterDrawable_OnSync, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::RSMaterialFilterDrawable>();
    ASSERT_NE(drawable, nullptr);
    EXPECT_FALSE(drawable->needSync_);
    drawable->OnSync();

    Drawing::Path drawingPath;
    drawingPath.AddRect(0, 0, 100, 100);
    std::shared_ptr<Drawing::Path> clipPath = std::make_shared<Drawing::Path>(drawingPath);
    drawable->stagingEmptyShape_ = true;
    drawable->stagingClipPath_ = clipPath;
    drawable->needSync_ = true;
    drawable->OnSync();
    EXPECT_TRUE(drawable->emptyShape_);
    EXPECT_EQ(drawable->clipPath_, clipPath);
}

/**
 * @tc.name: RSMaterialFilterDrawable_OnSyncRetainWithoutUpdate
 * @tc.desc: Test RSMaterialFilterDrawable OnSync retains synced clipPath across frames
 *           that have no OnUpdate (regression: ungated move cleared the clip every frame)
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSMaterialFilterDrawable_OnSyncRetainWithoutUpdate, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::RSMaterialFilterDrawable>();
    ASSERT_NE(drawable, nullptr);

    // Simulate a dirty frame: OnUpdate cached the clip path and set needSync_.
    Drawing::Path drawingPath;
    drawingPath.AddRect(0, 0, 100, 100);
    std::shared_ptr<Drawing::Path> clipPath = std::make_shared<Drawing::Path>(drawingPath);
    drawable->stagingEmptyShape_ = true;
    drawable->stagingClipPath_ = clipPath;
    drawable->needSync_ = true;
    drawable->OnSync();
    EXPECT_TRUE(drawable->emptyShape_);
    EXPECT_EQ(drawable->clipPath_, clipPath);
    // RSFilterDrawable::OnSync consumes needSync_.
    EXPECT_FALSE(drawable->needSync_);

    // Next frame without OnUpdate: stagingClipPath_ was moved out and needSync_ stays false.
    // OnSync must retain the last synced emptyShape_/clipPath_, otherwise the clip is lost.
    drawable->OnSync();
    EXPECT_TRUE(drawable->emptyShape_);
    EXPECT_EQ(drawable->clipPath_, clipPath);
}

/**
 * @tc.name: RSMaterialFilterDrawable_OnDraw
 * @tc.desc: Test RSMaterialFilterDrawable OnDraw
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSMaterialFilterDrawable_OnDraw, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::RSMaterialFilterDrawable>();
    ASSERT_NE(drawable, nullptr);
    EXPECT_FALSE(drawable->emptyShape_);
    EXPECT_EQ(drawable->clipPath_, nullptr);

    drawable->OnDraw(nullptr, nullptr);
    Drawing::Canvas canvas;
    drawable->OnDraw(&canvas, nullptr);
    Drawing::Rect rect;
    drawable->OnDraw(&canvas, &rect);

    Drawing::Path drawingPath;
    drawingPath.AddRect(0, 0, 100, 100);
    drawable->clipPath_ = std::make_shared<Drawing::Path>(drawingPath);
    drawable->OnDraw(&canvas, &rect);

    drawable->emptyShape_ = true;
    drawable->OnDraw(&canvas, &rect);
}

/**
 * @tc.name: RSMaterialFilterDrawable_OnFilterUpdated
 * @tc.desc: Test RSMaterialFilterDrawable OnFilterUpdated
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSMaterialFilterDrawable_OnFilterUpdated, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::RSMaterialFilterDrawable>();
    ASSERT_NE(drawable, nullptr);
    auto node = std::make_shared<RSRenderNode>(1);
    drawable->OnFilterUpdated(*node, nullptr);
    auto rsFilter = std::make_shared<RSFilter>();
    drawable->OnFilterUpdated(*node, rsFilter);
    auto drawingFilter = std::make_shared<RSDrawingFilter>();
    drawable->OnFilterUpdated(*node, drawingFilter);
}

/**
 * @tc.name: RSMaterialFilterDrawable_RenderWithDRM
 * @tc.desc: Test RSMaterialFilterDrawable RenderWithDRM
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSMaterialFilterDrawable_RenderWithDRM, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::RSMaterialFilterDrawable>();
    ASSERT_NE(drawable, nullptr);

    EXPECT_FALSE(drawable->RenderWithDRM(nullptr, nullptr));
    Drawing::Canvas canvas;
    EXPECT_TRUE(drawable->RenderWithDRM(&canvas, nullptr));
    Drawing::Rect rect;
    EXPECT_TRUE(drawable->RenderWithDRM(&canvas, &rect));
}

/**
 * @tc.name: RSMaterialFilterDrawable_GetClipBound
 * @tc.desc: Test RSMaterialFilterDrawable GetClipBound
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSMaterialFilterDrawable_GetClipBound, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::RSMaterialFilterDrawable>();
    ASSERT_NE(drawable, nullptr);

    Drawing::Canvas plainCanvas;
    auto clipBound = drawable->GetClipBound(plainCanvas);
    EXPECT_TRUE(clipBound.IsEmpty());

    auto surface = Drawing::Surface::MakeRasterN32Premul(10, 10);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas paintFilterCanvas(surface.get());

    paintFilterCanvas.SetFilterClipBounds(Drawing::RectI());
    clipBound = drawable->GetClipBound(paintFilterCanvas);
    EXPECT_EQ(clipBound, Drawing::RectI(0, 0, 10, 10));

    paintFilterCanvas.SetFilterClipBounds(Drawing::RectI(1, 1, 5, 5));
    clipBound = drawable->GetClipBound(paintFilterCanvas);
    EXPECT_EQ(clipBound, Drawing::RectI(1, 1, 5, 5));
}

/**
 * @tc.name: RSCompositingFilterDrawable_OnGenerate
 * @tc.desc: Test RSCompositingFilterDrawable OnGenerate
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSCompositingFilterDrawable_OnGenerate, TestSize.Level1)
{
    auto node = std::make_shared<RSRenderNode>(1);
    std::shared_ptr<RSFilter> filter =
        std::make_shared<RSDrawingFilter>(std::make_shared<RSRenderFilterParaBase>());
    std::shared_ptr<RSDrawable> ctfDrawable = DrawableV2::RSCompositingFilterDrawable::OnGenerate(*node);
    EXPECT_EQ(ctfDrawable, nullptr);
    node->GetMutableRenderProperties().GetEffectProperties().SetCompositingFilter(filter);
    ctfDrawable = DrawableV2::RSCompositingFilterDrawable::OnGenerate(*node);
    EXPECT_NE(ctfDrawable, nullptr);
}

/**
 * @tc.name: RSCompositingFilterDrawable_GetAbsRenderEffectRect
 * @tc.desc: Test RSCompositingFilterDrawable GetAbsRenderEffectRect
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSCompositingFilterDrawable_GetAbsRenderEffectRect, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::RSCompositingFilterDrawable>();
    ASSERT_NE(drawable, nullptr);

    Drawing::Canvas canvas(400, 400);
    Drawing::RectI clipBound(0, 0, 400, 400);
    RectF bound(300.0f, 300.0f, 200.0f, 200.0f);
    drawable->renderRelativeRectInfo_ = nullptr;
    EXPECT_EQ(clipBound,
        drawable->GetAbsRenderEffectRect(canvas, EffectRectType::SNAPSHOT, bound, clipBound));
    drawable->renderRelativeRectInfo_ = std::make_unique<DrawableV2::RSFilterDrawable::FilterRectInfo>();
    drawable->GetAbsRenderEffectRect(canvas, EffectRectType::SNAPSHOT, bound, clipBound);
}

/**
 * @tc.name: RSFilterDrawableGetMemorySizeEmpty
 * @tc.desc: With filter cache disabled GetMemorySize only adds the two node-name capacities; no cache managers.
 * @tc.type: FUNC
 * @tc.require: SR20260922905740
 */
HWTEST_F(RSFilterDrawableTest, RSFilterDrawableGetMemorySizeEmpty, TestSize.Level1)
{
    RSFilterCacheManager::SetFilterCacheEnabledByCCM(false);
    auto drawable = std::make_shared<DrawableV2::MockFilterDrawable>();
    ASSERT_NE(drawable, nullptr);
    ASSERT_EQ(drawable->cachePlanner_, nullptr);
    ASSERT_EQ(drawable->cacheManager_, nullptr);
 
    const size_t expected = drawable->GetStructSize() +
        drawable->stagingNodeName_.capacity() + drawable->renderNodeName_.capacity();
    EXPECT_EQ(drawable->GetMemorySize(), expected);
    // Shared filters and the GPU cache manager are excluded from CPU accounting.
    drawable->stagingFilter_ = std::make_shared<RSDrawingFilter>();
    drawable->renderFilter_ = std::make_shared<RSDrawingFilter>();
    EXPECT_EQ(drawable->GetMemorySize(), expected);
 
    RSFilterCacheManager::SetFilterCacheEnabledByCCM(true);
}

/**
 * @tc.name: RSFilterDrawableGetMemorySizeRectInfo
 * @tc.desc: Long node names use capacity() and each of the four rect-info blocks is counted once.
 * @tc.type: FUNC
 * @tc.require: SR20260922905740
 */
HWTEST_F(RSFilterDrawableTest, RSFilterDrawableGetMemorySizeRectInfo, TestSize.Level1)
{
    RSFilterCacheManager::SetFilterCacheEnabledByCCM(false);
    auto drawable = std::make_shared<DrawableV2::MockFilterDrawable>();
    ASSERT_NE(drawable, nullptr);
    drawable->stagingNodeName_ = std::string(64, 'a');
    drawable->renderNodeName_ = std::string(32, 'b');
    drawable->stagingRelativeRectInfo_ = std::make_unique<DrawableV2::RSFilterDrawable::FilterRectInfo>();
    drawable->renderRelativeRectInfo_ = std::make_unique<DrawableV2::RSFilterDrawable::FilterRectInfo>();
    drawable->stagingVisibleRectInfo_ = std::make_unique<DrawableV2::RSFilterDrawable::FilterVisibleRectInfo>();
    drawable->lastStagingVisibleRectInfo_ =
        std::make_unique<DrawableV2::RSFilterDrawable::FilterVisibleRectInfo>();
 
    const size_t expected = drawable->GetStructSize() +
        drawable->stagingNodeName_.capacity() + drawable->renderNodeName_.capacity() +
        sizeof(*drawable->stagingRelativeRectInfo_) + sizeof(*drawable->renderRelativeRectInfo_) +
        sizeof(*drawable->stagingVisibleRectInfo_) + sizeof(*drawable->lastStagingVisibleRectInfo_);
    EXPECT_EQ(drawable->GetMemorySize(), expected);
 
    RSFilterCacheManager::SetFilterCacheEnabledByCCM(true);
}

/**
 * @tc.name: RSFilterDrawableGetMemorySizeCachePlanner
 * @tc.desc: When filter cache is enabled the CPU-side cache planner is counted, the GPU-side
 *           cache manager is not.
 * @tc.type: FUNC
 * @tc.require: SR20260922905740
 */
HWTEST_F(RSFilterDrawableTest, RSFilterDrawableGetMemorySizeCachePlanner, TestSize.Level1)
{
    RSFilterCacheManager::SetFilterCacheEnabledByCCM(true);
    auto drawable = std::make_shared<DrawableV2::MockFilterDrawable>();
    ASSERT_NE(drawable, nullptr);
    ASSERT_NE(drawable->cachePlanner_, nullptr);
    ASSERT_NE(drawable->cacheManager_, nullptr);
 
    const size_t expected = drawable->GetStructSize() +
        drawable->stagingNodeName_.capacity() + drawable->renderNodeName_.capacity() +
        sizeof(*drawable->cachePlanner_);
    EXPECT_EQ(drawable->GetMemorySize(), expected);
    EXPECT_GT(drawable->GetMemorySize(), drawable->GetStructSize());
}

/**
 * @tc.name: RSBackgroundFilterDrawableGetStructSize
 * @tc.desc: RSBackgroundFilterDrawable::GetStructSize reports its concrete size, larger than the base.
 * @tc.type: FUNC
 * @tc.require: SR20260922905740
 */
HWTEST_F(RSFilterDrawableTest, RSBackgroundFilterDrawableGetStructSize, TestSize.Level1)
{
    DrawableV2::RSBackgroundFilterDrawable drawable;
    EXPECT_EQ(drawable.GetStructSize(), sizeof(DrawableV2::RSBackgroundFilterDrawable));
    EXPECT_GT(drawable.GetStructSize(), sizeof(DrawableV2::RSFilterDrawable));
}

/**
 * @tc.name: RSBackgroundEffectDrawableGetStructSize
 * @tc.desc: RSBackgroundEffectDrawable::GetStructSize reports its concrete size, larger than the base.
 * @tc.type: FUNC
 * @tc.require: SR20260922905740
 */
HWTEST_F(RSFilterDrawableTest, RSBackgroundEffectDrawableGetStructSize, TestSize.Level1)
{
    DrawableV2::RSBackgroundEffectDrawable drawable;
    EXPECT_EQ(drawable.GetStructSize(), sizeof(DrawableV2::RSBackgroundEffectDrawable));
    EXPECT_GT(drawable.GetStructSize(), sizeof(DrawableV2::RSFilterDrawable));
}

/**
 * @tc.name: RSMaterialFilterDrawableGetStructSize
 * @tc.desc: RSMaterialFilterDrawable::GetStructSize reports its concrete size, larger than the base.
 * @tc.type: FUNC
 * @tc.require: SR20260922905740
 */
HWTEST_F(RSFilterDrawableTest, RSMaterialFilterDrawableGetStructSize, TestSize.Level1)
{
    DrawableV2::RSMaterialFilterDrawable drawable;
    EXPECT_EQ(drawable.GetStructSize(), sizeof(DrawableV2::RSMaterialFilterDrawable));
    EXPECT_GT(drawable.GetStructSize(), sizeof(DrawableV2::RSFilterDrawable));
}

/**
 * @tc.name: RSCoverageFilterDrawableGetStructSize
 * @tc.desc: RSCoverageFilterDrawable::GetStructSize reports its concrete size, larger than the base.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, RSCoverageFilterDrawableGetStructSize, TestSize.Level1)
{
    DrawableV2::RSCoverageFilterDrawable drawable;
    EXPECT_EQ(drawable.GetStructSize(), sizeof(DrawableV2::RSCoverageFilterDrawable));
    EXPECT_GT(drawable.GetStructSize(), sizeof(DrawableV2::RSFilterDrawable));
}

/**
 * @tc.name: CoverageFilterDrawableOnGenerateWithoutFilter
 * @tc.desc: No coverage filter means no drawable is generated.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageFilterDrawableOnGenerateWithoutFilter, TestSize.Level1)
{
    RSRenderNode node(1);
    auto& properties = node.GetMutableRenderProperties();
    EXPECT_EQ(properties.GetCoverageNGFilter(), nullptr);
    EXPECT_EQ(DrawableV2::RSCoverageFilterDrawable::OnGenerate(node), nullptr);

    // An all-zero pixel stretch is invalid and must not produce a drawing filter either.
    auto zeroFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(zeroFilter, nullptr);
    properties.SetCoverageNGFilter(zeroFilter);
    properties.GetEffectProperties().GenerateCoverageFilter();
    EXPECT_EQ(properties.GetCoverageFilter(), nullptr);
    EXPECT_EQ(DrawableV2::RSCoverageFilterDrawable::OnGenerate(node), nullptr);
}
/**
 * @tc.name: CoverageFilterDrawableOnGenerateWithFilter
 * @tc.desc: A coverage filter generates a drawable that can update.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageFilterDrawableOnGenerateWithFilter, TestSize.Level1)
{
    RSRenderNode node(1);
    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    psFilter->Setter<PixelStretchLeftRenderTag>(5.f);
    node.GetMutableRenderProperties().SetCoverageNGFilter(psFilter);
    node.GetMutableRenderProperties().GetEffectProperties().GenerateCoverageFilter();
    auto drawable = DrawableV2::RSCoverageFilterDrawable::OnGenerate(node);
    ASSERT_NE(drawable, nullptr);
    EXPECT_TRUE(drawable->OnUpdate(node));
}
/**
 * @tc.name: CoverageFilterDrawableOnGenerateWithBackgroundFilter
 * @tc.desc: A coverage filter still generates a drawable when a background filter exists.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageFilterDrawableOnGenerateWithBackgroundFilter, TestSize.Level1)
{
    RSRenderNode node(1);
    auto& properties = node.GetMutableRenderProperties();
    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    psFilter->Setter<PixelStretchLeftRenderTag>(-5.f);
    properties.SetCoverageNGFilter(psFilter);
    properties.GetEffectProperties().GenerateCoverageFilter();
    properties.SetBackgroundBlurRadius(10.f);
    properties.GetEffectProperties().GenerateBackgroundBlurFilter();
    EXPECT_NE(DrawableV2::RSCoverageFilterDrawable::OnGenerate(node), nullptr);
}
/**
 * @tc.name: CoverageFilterDrawableOnGenerateWithNonPixelStretchFilter
 * @tc.desc: The coverage slot generates a drawable for a non-pixel-stretch filter.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageFilterDrawableOnGenerateWithNonPixelStretchFilter, TestSize.Level1)
{
    RSRenderNode node(1);
    auto blurFilter = std::static_pointer_cast<RSNGRenderBlurFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::BLUR));
    ASSERT_NE(blurFilter, nullptr);
    blurFilter->Setter<BlurRadiusXRenderTag>(10.f);
    node.GetMutableRenderProperties().SetCoverageNGFilter(blurFilter);
    node.GetMutableRenderProperties().GetEffectProperties().GenerateCoverageFilter();
    EXPECT_NE(DrawableV2::RSCoverageFilterDrawable::OnGenerate(node), nullptr);
}

/**
 * @tc.name: CoveragePercentStretchPassesNodeGeometryToGE
 * @tc.desc: GE receives unchanged ratios and the current node geometry, not the cropped snapshot.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoveragePercentStretchPassesNodeGeometryToGE, TestSize.Level1)
{
    RSRenderNode node(1);
    auto& properties = node.GetMutableRenderProperties();
    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchPercentFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH_PERCENT));
    ASSERT_NE(psFilter, nullptr);
    constexpr float horizontalRatio = 0.5f;
    constexpr float verticalRatio = 0.25f;
    psFilter->Setter<PixelStretchPercentLeftRenderTag>(horizontalRatio);
    psFilter->Setter<PixelStretchPercentTopRenderTag>(verticalRatio);
    properties.SetCoverageNGFilter(psFilter);
    properties.GetEffectProperties().GenerateCoverageFilter();
    auto drawable = std::static_pointer_cast<DrawableV2::RSCoverageFilterDrawable>(
        DrawableV2::RSCoverageFilterDrawable::OnGenerate(node));
    ASSERT_NE(drawable, nullptr);
    ASSERT_TRUE(drawable->OnUpdate(node));
    drawable->OnSync();

    Drawing::Canvas canvasTest;
    RSPaintFilterCanvas paintFilterCanvas(&canvasTest);
    constexpr float initialWidth = 199.5f;
    constexpr float initialHeight = 99.5f;
    Drawing::Rect rect(0.f, 0.f, initialWidth, initialHeight);
    Drawing::RectI snapshotRect(0, 0, 199, 99);
    Drawing::RectI drawRect(0, 0, 209, 109);
    drawable->SetFilterGeometry(&paintFilterCanvas, &rect, snapshotRect, drawRect);

    auto drawingFilter = std::static_pointer_cast<RSDrawingFilter>(drawable->renderFilter_);
    ASSERT_NE(drawingFilter, nullptr);
    ASSERT_NE(drawingFilter->visualEffectContainer_, nullptr);
    auto& filters = drawingFilter->visualEffectContainer_->GetFilters();
    ASSERT_FALSE(filters.empty());
    auto params = filters.front()->GetImpl()->GetParams<Drawing::GEPixelStretchPercentShaderFilterParams>();
    ASSERT_NE(params, nullptr);
    EXPECT_EQ(filters.front()->GetName(), "PixelStretchPercent");
    EXPECT_FLOAT_EQ(params->left, horizontalRatio);
    EXPECT_FLOAT_EQ(params->top, verticalRatio);
    const auto& initialGeometry = filters.front()->GetCanvasInfo();
    EXPECT_FLOAT_EQ(initialGeometry.geoWidth, std::ceil(initialWidth));
    EXPECT_FLOAT_EQ(initialGeometry.geoHeight, std::ceil(initialHeight));

    constexpr float resizedWidth = 299.5f;
    constexpr float resizedHeight = 199.5f;
    Drawing::Rect resized(0.f, 0.f, resizedWidth, resizedHeight);
    drawable->SetFilterGeometry(&paintFilterCanvas, &resized, snapshotRect, drawRect);
    const auto& resizedGeometry = filters.front()->GetCanvasInfo();
    EXPECT_FLOAT_EQ(resizedGeometry.geoWidth, std::ceil(resizedWidth));
    EXPECT_FLOAT_EQ(resizedGeometry.geoHeight, std::ceil(resizedHeight));
    EXPECT_FLOAT_EQ(params->left, horizontalRatio);
    EXPECT_FLOAT_EQ(params->top, verticalRatio);
    EXPECT_FLOAT_EQ(psFilter->Getter<PixelStretchPercentLeftRenderTag>()->Get(), horizontalRatio);
    EXPECT_FLOAT_EQ(psFilter->Getter<PixelStretchPercentTopRenderTag>()->Get(), verticalRatio);
}

/**
 * @tc.name: CoverageFilterDrawableOtherFilterGeometry
 * @tc.desc: A non-pixel-stretch coverage filter keeps the snapshot rect as its percent basis.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageFilterDrawableOtherFilterGeometry, TestSize.Level1)
{
    RSRenderNode node(1);
    auto& properties = node.GetMutableRenderProperties();
    auto blurFilter = std::static_pointer_cast<RSNGRenderBlurFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::BLUR));
    ASSERT_NE(blurFilter, nullptr);
    blurFilter->Setter<BlurRadiusXRenderTag>(10.f);
    properties.SetCoverageNGFilter(blurFilter);
    properties.GetEffectProperties().GenerateCoverageFilter();
    auto drawable = std::static_pointer_cast<DrawableV2::RSCoverageFilterDrawable>(
        DrawableV2::RSCoverageFilterDrawable::OnGenerate(node));
    ASSERT_NE(drawable, nullptr);
    ASSERT_TRUE(drawable->OnUpdate(node));
    drawable->OnSync();

    Drawing::Canvas canvasTest;
    RSPaintFilterCanvas paintFilterCanvas(&canvasTest);
    Drawing::Rect rect(0.0f, 0.0f, 200.0f, 100.0f);
    Drawing::RectI snapshotRect(0, 0, 200, 100);
    Drawing::RectI drawRect(0, 0, 200, 100);
    drawable->SetFilterGeometry(&paintFilterCanvas, &rect, snapshotRect, drawRect);

    auto drawingFilter = std::static_pointer_cast<RSDrawingFilter>(drawable->renderFilter_);
    ASSERT_NE(drawingFilter, nullptr);
    ASSERT_NE(drawingFilter->visualEffectContainer_, nullptr);
    auto& filters = drawingFilter->visualEffectContainer_->GetFilters();
    ASSERT_FALSE(filters.empty());
    // Blur keeps the snapshot equal to the node rect, so the base basis reports the same size here.
    EXPECT_EQ(filters[0]->GetCanvasInfo().geoWidth, 200.0f);
    EXPECT_EQ(filters[0]->GetCanvasInfo().geoHeight, 100.0f);
}

/**
 * @tc.name: CoverageFilterDrawableOnUpdateWithoutFilter
 * @tc.desc: OnUpdate returns false when no coverage filter is set.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageFilterDrawableOnUpdateWithoutFilter, TestSize.Level1)
{
    RSRenderNode node(1);
    DrawableV2::RSCoverageFilterDrawable drawable;
    EXPECT_FALSE(drawable.OnUpdate(node));
}
/**
 * @tc.name: CoverageFilterDrawableOnSyncWithoutFusedSkip
 * @tc.desc: OnSync keeps the drawable visible when fusion did not skip it.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageFilterDrawableOnSyncWithoutFusedSkip, TestSize.Level1)
{
    DrawableV2::RSCoverageFilterDrawable drawable;
    drawable.OnSync();
    EXPECT_FALSE(drawable.skipDraw_);
}
/**
 * @tc.name: CoverageFilterDrawableOnSyncWithFusedSkip
 * @tc.desc: OnSync keeps the fused-skip flag when fusion took over drawing.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageFilterDrawableOnSyncWithFusedSkip, TestSize.Level1)
{
    DrawableV2::RSCoverageFilterDrawable drawable;
    drawable.SetFusedSkip(true);
    EXPECT_TRUE(drawable.IsFusedSkip());
    drawable.OnSync();
    EXPECT_TRUE(drawable.skipDraw_);
}
/**
 * @tc.name: CoverageFilterDrawableOnDrawWithFusedSkip
 * @tc.desc: OnDraw returns immediately when fusion took over drawing.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageFilterDrawableOnDrawWithFusedSkip, TestSize.Level1)
{
    auto drawingFilter = std::make_shared<RSDrawingFilter>();
    drawingFilter->SetNGRenderFilter(RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    // The GE container is built by the filter itself on sync.
    drawingFilter->OnSync();
    ASSERT_NE(drawingFilter->visualEffectContainer_, nullptr);

    DrawableV2::RSCoverageFilterDrawable drawable;
    drawable.renderFilter_ = drawingFilter;
    drawable.SetFusedSkip(true);
    drawable.OnSync();
    ASSERT_TRUE(drawable.skipDraw_);

    Drawing::Canvas canvasTest;
    RSPaintFilterCanvas paintFilterCanvas(&canvasTest);
    Drawing::Rect rect(0.0f, 0.0f, 100.0f, 100.0f);
    drawable.OnDraw(&paintFilterCanvas, &rect);
    // The fused skip must return before the filter records any draw geometry.
    for (auto& filter : drawingFilter->visualEffectContainer_->GetFilters()) {
        EXPECT_EQ(filter->GetCanvasInfo().geoWidth, 0.0f);
        EXPECT_EQ(filter->GetCanvasInfo().geoHeight, 0.0f);
    }

    // Control: without skip the same draw records geometry.
    drawable.SetFusedSkip(false);
    drawable.OnSync();
    ASSERT_FALSE(drawable.skipDraw_);
    drawable.OnDraw(&paintFilterCanvas, &rect);
    for (auto& filter : drawingFilter->visualEffectContainer_->GetFilters()) {
        EXPECT_GT(filter->GetCanvasInfo().geoWidth, 0.0f);
        EXPECT_GT(filter->GetCanvasInfo().geoHeight, 0.0f);
    }
}
/**
 * @tc.name: CoverageFilterDrawableOnDrawWithoutFusedSkip
 * @tc.desc: OnDraw does not return early when fusion did not skip the drawable.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageFilterDrawableOnDrawWithoutFusedSkip, TestSize.Level1)
{
    DrawableV2::RSCoverageFilterDrawable drawable;
    ASSERT_FALSE(drawable.skipDraw_);
    drawable.OnDraw(nullptr, nullptr);
    EXPECT_FALSE(drawable.skipDraw_);
}
/**
 * @tc.name: CoverageFilterDrawableOnUpdateCreatesRectInfo
 * @tc.desc: A plain coverage filter whose rect equals the bounds gets an identity rect info.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageFilterDrawableOnUpdateCreatesRectInfo, TestSize.Level1)
{
    RSRenderNode node(1);
    auto& properties = node.GetMutableRenderProperties();
    auto blurFilter = std::static_pointer_cast<RSNGRenderBlurFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::BLUR));
    ASSERT_NE(blurFilter, nullptr);
    blurFilter->Setter<BlurRadiusXRenderTag>(10.f);
    // The blur draw rect only differs from the bounds when the expansion is enabled.
    blurFilter->Setter<OHOS::Rosen::BlurExpandDrawRegionRenderTag>(true);
    properties.SetCoverageNGFilter(blurFilter);
    properties.GetEffectProperties().GenerateCoverageFilter();
    properties.SetBounds(Vector4f(0.f, 0.f, 100.f, 100.f));

    auto drawable = std::make_shared<DrawableV2::RSCoverageFilterDrawable>();
    ASSERT_TRUE(drawable->OnUpdate(node));
    auto filter = properties.GetCoverageFilter();
    ASSERT_NE(filter, nullptr);
    drawable->UpdateFilterRectInfo(properties.GetBoundsRect(), filter);
    ASSERT_NE(drawable->stagingRelativeRectInfo_, nullptr);
    EXPECT_EQ(drawable->stagingRelativeRectInfo_->snapshotRect_, properties.GetBoundsRect());
}
/**
 * @tc.name: CoverageFilterDrawableOnUpdateWithFilterRect
 * @tc.desc: A stretch filter whose rect differs from the bounds skips the identity rect fallback.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageFilterDrawableOnUpdateWithFilterRect, TestSize.Level1)
{
    RSRenderNode node(1);
    auto& properties = node.GetMutableRenderProperties();
    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(psFilter, nullptr);
    psFilter->Setter<PixelStretchLeftRenderTag>(5.f);
    properties.SetCoverageNGFilter(psFilter);
    properties.GetEffectProperties().GenerateCoverageFilter();
    properties.SetBounds(Vector4f(0.f, 0.f, 100.f, 100.f));

    auto drawable = std::make_shared<DrawableV2::RSCoverageFilterDrawable>();
    ASSERT_TRUE(drawable->OnUpdate(node));
    auto filter = properties.GetCoverageFilter();
    ASSERT_NE(filter, nullptr);
    drawable->UpdateFilterRectInfo(properties.GetBoundsRect(), filter);
    ASSERT_NE(drawable->stagingRelativeRectInfo_, nullptr);
    EXPECT_FLOAT_EQ(drawable->stagingRelativeRectInfo_->snapshotRect_.GetWidth(), 100.0f);
}

/**
 * @tc.name: CoverageFilterFusedSkipSurvivesSync
 * @tc.desc: A cache-only sync must not re-enable a drawable that was skipped by the fuse.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageFilterFusedSkipSurvivesSync, TestSize.Level1)
{
    auto drawable = std::make_shared<DrawableV2::RSCoverageFilterDrawable>();
    ASSERT_NE(drawable, nullptr);
    EXPECT_FALSE(drawable->IsFusedSkip());
    EXPECT_FALSE(drawable->skipDraw_);

    drawable->SetFusedSkip(true);
    EXPECT_TRUE(drawable->IsFusedSkip());
    drawable->OnSync();
    EXPECT_TRUE(drawable->IsFusedSkip());
    EXPECT_TRUE(drawable->skipDraw_);

    drawable->OnSync();
    EXPECT_TRUE(drawable->IsFusedSkip());
    EXPECT_TRUE(drawable->skipDraw_);
}

/**
 * @tc.name: CoverageFilterClipRectsOnNarrowSurface
 * @tc.desc: A drawing surface narrower than the expanded rect still keeps its last visible column.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageFilterClipRectsOnNarrowSurface, TestSize.Level1)
{
    RSRenderNode node(1);
    auto& properties = node.GetMutableRenderProperties();
    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(psFilter, nullptr);
    psFilter->Setter<PixelStretchRightRenderTag>(10.f);
    properties.SetCoverageNGFilter(psFilter);
    properties.GetEffectProperties().GenerateCoverageFilter();
    DrawableV2::RSCoverageFilterDrawable drawable;
    ASSERT_TRUE(drawable.OnUpdate(node));
    drawable.OnSync();

    auto surface = Drawing::Surface::MakeRasterN32Premul(105, 200);
    ASSERT_NE(surface, nullptr);
    auto canvas = surface->GetCanvas();
    ASSERT_NE(canvas, nullptr);

    Drawing::Rect rect(0.f, 0.f, 100.f, 100.f);
    Drawing::RectI snapshotRect;
    Drawing::RectI drawRect;
    ASSERT_TRUE(DrawableV2::RSEffectDrawableUtils::CalcPixelStretchRects(
        *canvas, rect, drawable.renderFilter_, snapshotRect, drawRect));

    EXPECT_EQ(drawRect.GetRight(), 105);
    EXPECT_EQ(snapshotRect.GetRight(), 99);
}

/**
 * @tc.name: CoverageFilterKeepsClipColumn
 * @tc.desc: A parent clip cutting the node horizontally must not make the draw rect one column wider than the snapshot.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageFilterKeepsClipColumn, TestSize.Level1)
{
    RSRenderNode node(1);
    auto& properties = node.GetMutableRenderProperties();
    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(psFilter, nullptr);
    psFilter->Setter<PixelStretchBottomRenderTag>(10.f);
    properties.SetCoverageNGFilter(psFilter);
    properties.GetEffectProperties().GenerateCoverageFilter();
    DrawableV2::RSCoverageFilterDrawable drawable;
    ASSERT_TRUE(drawable.OnUpdate(node));
    drawable.OnSync();

    auto surface = Drawing::Surface::MakeRasterN32Premul(200, 200);
    ASSERT_NE(surface, nullptr);
    auto canvas = surface->GetCanvas();
    ASSERT_NE(canvas, nullptr);
    canvas->ClipRect(Drawing::Rect(0.f, 0.f, 80.f, 200.f), Drawing::ClipOp::INTERSECT, false);

    Drawing::Rect rect(0.f, 0.f, 100.f, 100.f);
    Drawing::RectI snapshotRect;
    Drawing::RectI drawRect;
    ASSERT_TRUE(DrawableV2::RSEffectDrawableUtils::CalcPixelStretchRects(
        *canvas, rect, drawable.renderFilter_, snapshotRect, drawRect));

    EXPECT_EQ(drawRect.GetRight(), snapshotRect.GetRight());
    EXPECT_EQ(snapshotRect.GetRight(), 79);
    EXPECT_GT(drawRect.GetBottom(), 100);
}

/**
 * @tc.name: CoverageFilterZeroStretchIsNotAStretch
 * @tc.desc: An all-zero stretch is invalid and does not count as an active pixel stretch.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageFilterZeroStretchIsNotAStretch, TestSize.Level1)
{
    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(psFilter, nullptr);
    auto drawingFilter = std::make_shared<RSDrawingFilter>();
    drawingFilter->SetNGRenderFilter(psFilter);

    auto surface = Drawing::Surface::MakeRasterN32Premul(200, 200);
    ASSERT_NE(surface, nullptr);
    auto canvas = surface->GetCanvas();
    ASSERT_NE(canvas, nullptr);
    Drawing::Rect rect(0.f, 0.f, 100.f, 100.f);
    Drawing::RectI snapshotRect;
    Drawing::RectI drawRect;
    EXPECT_FALSE(DrawableV2::RSEffectDrawableUtils::ApplyCoverageFilterRects(
        canvas.get(), &rect, drawingFilter, snapshotRect, drawRect));

    psFilter->Setter<PixelStretchLeftRenderTag>(5.f);
    EXPECT_TRUE(DrawableV2::RSEffectDrawableUtils::ApplyCoverageFilterRects(
        canvas.get(), &rect, drawingFilter, snapshotRect, drawRect));
    EXPECT_EQ(snapshotRect.GetRight(), 99);
}

/**
 * @tc.name: CoverageFilterRightStretchKeepsLastVisibleColumn
 * @tc.desc: A right-only stretch expands up to the parent clip edge while keeping the clipped snapshot bounds.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageFilterRightStretchKeepsLastVisibleColumn, TestSize.Level1)
{
    RSRenderNode node(1);
    auto& properties = node.GetMutableRenderProperties();
    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(psFilter, nullptr);
    psFilter->Setter<PixelStretchRightRenderTag>(10.f);
    properties.SetCoverageNGFilter(psFilter);
    properties.GetEffectProperties().GenerateCoverageFilter();
    DrawableV2::RSCoverageFilterDrawable drawable;
    ASSERT_TRUE(drawable.OnUpdate(node));
    drawable.OnSync();

    auto surface = Drawing::Surface::MakeRasterN32Premul(200, 200);
    ASSERT_NE(surface, nullptr);
    auto canvas = surface->GetCanvas();
    ASSERT_NE(canvas, nullptr);
    canvas->ClipRect(Drawing::Rect(0.f, 0.f, 80.f, 200.f), Drawing::ClipOp::INTERSECT, false);

    Drawing::Rect rect(0.f, 0.f, 100.f, 100.f);
    Drawing::RectI snapshotRect;
    Drawing::RectI drawRect;
    ASSERT_TRUE(DrawableV2::RSEffectDrawableUtils::CalcPixelStretchRects(
        *canvas, rect, drawable.renderFilter_, snapshotRect, drawRect));

    EXPECT_EQ(drawRect.GetRight(), 80);
    EXPECT_EQ(snapshotRect.GetRight(), 79);
    EXPECT_EQ(drawRect.GetBottom(), 99);
}

/**
 * @tc.name: CoverageFilterKeepsSubpixelBandUnderScale
 * @tc.desc: A fractional stretch survives the scaling matrix instead of being rounded in the local space.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageFilterKeepsSubpixelBandUnderScale, TestSize.Level1)
{
    RSRenderNode node(1);
    auto& properties = node.GetMutableRenderProperties();
    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(psFilter, nullptr);
    psFilter->Setter<PixelStretchRightRenderTag>(0.25f);
    properties.SetCoverageNGFilter(psFilter);
    properties.GetEffectProperties().GenerateCoverageFilter();
    DrawableV2::RSCoverageFilterDrawable drawable;
    ASSERT_TRUE(drawable.OnUpdate(node));
    drawable.OnSync();

    auto surface = Drawing::Surface::MakeRasterN32Premul(900, 200);
    ASSERT_NE(surface, nullptr);
    auto canvas = surface->GetCanvas();
    ASSERT_NE(canvas, nullptr);
    Drawing::Matrix matrix;
    matrix.SetScale(8.f, 8.f);
    canvas->SetMatrix(matrix);

    Drawing::Rect rect(0.f, 0.f, 100.f, 100.f);
    Drawing::RectI snapshotRect;
    Drawing::RectI drawRect;
    ASSERT_TRUE(DrawableV2::RSEffectDrawableUtils::CalcPixelStretchRects(
        *canvas, rect, drawable.renderFilter_, snapshotRect, drawRect));

    EXPECT_EQ(drawRect.GetRight(), 801);
    EXPECT_EQ(snapshotRect.GetRight(), 799);
}

/**
 * @tc.name: CoverageFilterUsesClippedBoundsForFractionalTranslation
 * @tc.desc: The snapshot and the stretch output share the same clipped node bounds.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageFilterUsesClippedBoundsForFractionalTranslation, TestSize.Level1)
{
    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(psFilter, nullptr);
    constexpr float band = 20.f;
    psFilter->Setter<PixelStretchLeftRenderTag>(band);
    psFilter->Setter<PixelStretchTopRenderTag>(band);
    auto filter = std::make_shared<RSDrawingFilter>();
    filter->SetNGRenderFilter(psFilter);

    auto surface = Drawing::Surface::MakeRasterN32Premul(400, 400);
    ASSERT_NE(surface, nullptr);
    auto canvas = surface->GetCanvas();
    ASSERT_NE(canvas, nullptr);
    constexpr float origin = 99.7f;
    canvas->Translate(origin, origin);
    const auto parentClip = canvas->GetDeviceClipBounds();
    Drawing::RectI snapshot;
    Drawing::RectI draw;
    ASSERT_TRUE(DrawableV2::RSEffectDrawableUtils::CalcPixelStretchRects(
        *canvas, Drawing::Rect(0.f, 0.f, 200.6f, 200.6f), filter, snapshot, draw));
    EXPECT_EQ(snapshot, Drawing::RectI(100, 100, 299, 299));
    EXPECT_EQ(draw, Drawing::RectI(80, 80, 299, 299));
    EXPECT_EQ(canvas->GetDeviceClipBounds(), parentClip);
}

/**
 * @tc.name: CoverageStretchRejectsSingularMatrix
 * @tc.desc: A collapsed axis prevents mapping the snapshot to local coordinates.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageStretchRejectsSingularMatrix, TestSize.Level1)
{
    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(psFilter, nullptr);
    psFilter->Setter<PixelStretchRightRenderTag>(10.f);
    auto filter = std::make_shared<RSDrawingFilter>();
    filter->SetNGRenderFilter(psFilter);

    auto surface = Drawing::Surface::MakeRasterN32Premul(100, 100);
    ASSERT_NE(surface, nullptr);
    auto canvas = surface->GetCanvas();
    ASSERT_NE(canvas, nullptr);
    canvas->Scale(0.f, 1.f);
    Drawing::RectI snapshot;
    Drawing::RectI draw;
    EXPECT_FALSE(DrawableV2::RSEffectDrawableUtils::CalcPixelStretchRects(
        *canvas, Drawing::Rect(0, 0, 60, 60), filter, snapshot, draw));
    EXPECT_TRUE(snapshot.IsEmpty());
    EXPECT_TRUE(draw.IsEmpty());
}

/**
 * @tc.name: CoverageStretchRejectsFullyClippedSnapshot
 * @tc.desc: An empty source stops rectangle calculation and preserves the parent clip.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageStretchRejectsFullyClippedSnapshot, TestSize.Level1)
{
    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(psFilter, nullptr);
    psFilter->Setter<PixelStretchRightRenderTag>(10.f);
    auto filter = std::make_shared<RSDrawingFilter>();
    filter->SetNGRenderFilter(psFilter);

    auto surface = Drawing::Surface::MakeRasterN32Premul(100, 100);
    ASSERT_NE(surface, nullptr);
    auto canvas = surface->GetCanvas();
    ASSERT_NE(canvas, nullptr);
    canvas->ClipRect(Drawing::Rect(0, 0, 20, 20), Drawing::ClipOp::INTERSECT, false);
    const auto parentClip = canvas->GetDeviceClipBounds();
    Drawing::RectI snapshot;
    Drawing::RectI draw;
    EXPECT_FALSE(DrawableV2::RSEffectDrawableUtils::CalcPixelStretchRects(
        *canvas, Drawing::Rect(40, 40, 60, 60), filter, snapshot, draw));
    EXPECT_TRUE(snapshot.IsEmpty());
    EXPECT_TRUE(draw.IsEmpty());
    EXPECT_EQ(canvas->GetDeviceClipBounds(), parentClip);
}

/**
 * @tc.name: CoverageStretchRejectsOverflowingPercentBand
 * @tc.desc: A finite ratio that overflows after scaling does not produce an output rectangle.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageStretchRejectsOverflowingPercentBand, TestSize.Level1)
{
    auto stretch = std::static_pointer_cast<RSNGRenderPixelStretchPercentFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH_PERCENT));
    ASSERT_NE(stretch, nullptr);
    stretch->Setter<PixelStretchPercentLeftRenderTag>(std::numeric_limits<float>::max());
    auto filter = std::make_shared<RSDrawingFilter>();
    filter->SetNGRenderFilter(stretch);
    auto surface = Drawing::Surface::MakeRasterN32Premul(100, 100);
    ASSERT_NE(surface, nullptr);
    auto canvas = surface->GetCanvas();
    ASSERT_NE(canvas, nullptr);
    Drawing::RectI snapshot;
    Drawing::RectI draw;
    EXPECT_FALSE(DrawableV2::RSEffectDrawableUtils::CalcPixelStretchRects(
        *canvas, Drawing::Rect(0, 0, 60, 60), filter, snapshot, draw));
    EXPECT_TRUE(snapshot.IsEmpty());
    EXPECT_TRUE(draw.IsEmpty());
}

/**
 * @tc.name: CoverageStretchInKeepsOutputInsideSnapshot
 * @tc.desc: A negative band leaves the clipped output bounds unchanged.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageStretchInKeepsOutputInsideSnapshot, TestSize.Level1)
{
    auto stretch = std::static_pointer_cast<RSNGRenderPixelStretchPercentFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH_PERCENT));
    ASSERT_NE(stretch, nullptr);
    constexpr float shrinkRatio = -0.25f;
    stretch->Setter<PixelStretchPercentLeftRenderTag>(shrinkRatio);
    auto filter = std::make_shared<RSDrawingFilter>();
    filter->SetNGRenderFilter(stretch);
    auto surface = Drawing::Surface::MakeRasterN32Premul(100, 100);
    ASSERT_NE(surface, nullptr);
    auto canvas = surface->GetCanvas();
    ASSERT_NE(canvas, nullptr);
    canvas->ClipRect(Drawing::Rect(10, 10, 50, 50), Drawing::ClipOp::INTERSECT, false);
    const auto parentClip = canvas->GetDeviceClipBounds();
    Drawing::RectI snapshot;
    Drawing::RectI draw;
    ASSERT_TRUE(DrawableV2::RSEffectDrawableUtils::CalcPixelStretchRects(
        *canvas, Drawing::Rect(0, 0, 60, 60), filter, snapshot, draw));
    EXPECT_EQ(snapshot, Drawing::RectI(10, 10, 49, 49));
    EXPECT_EQ(draw, snapshot);
    EXPECT_EQ(canvas->GetDeviceClipBounds(), parentClip);
}

/**
 * @tc.name: CoverageStretchRejectsNonRightAngleRotation
 * @tc.desc: Non-multiple-of-90 rotation skips pixel stretch rect calculation while 90-degree rotation succeeds.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageStretchRejectsNonRightAngleRotation, TestSize.Level1)
{
    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(psFilter, nullptr);
    psFilter->Setter<PixelStretchRightRenderTag>(10.f);
    auto filter = std::make_shared<RSDrawingFilter>();
    filter->SetNGRenderFilter(psFilter);

    auto surface = Drawing::Surface::MakeRasterN32Premul(200, 200);
    ASSERT_NE(surface, nullptr);
    auto canvas = surface->GetCanvas();
    ASSERT_NE(canvas, nullptr);

    canvas->Save();
    canvas->Rotate(45.f);
    Drawing::RectI snapshot;
    Drawing::RectI draw;
    EXPECT_FALSE(DrawableV2::RSEffectDrawableUtils::CalcPixelStretchRects(
        *canvas, Drawing::Rect(0.f, 0.f, 100.f, 100.f), filter, snapshot, draw));
    EXPECT_TRUE(snapshot.IsEmpty());
    EXPECT_TRUE(draw.IsEmpty());
    canvas->Restore();

    canvas->Rotate(90.f, 50.f, 50.f);
    ASSERT_TRUE(DrawableV2::RSEffectDrawableUtils::CalcPixelStretchRects(
        *canvas, Drawing::Rect(0.f, 0.f, 100.f, 100.f), filter, snapshot, draw));
    EXPECT_FALSE(snapshot.IsEmpty());
    EXPECT_FALSE(draw.IsEmpty());
}

/**
 * @tc.name: CoverageFilterRenderDRMFalse
 * @tc.desc: Coverage filter does not support DRM fallback rendering.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageFilterRenderDRMFalse, TestSize.Level1)
{
    DrawableV2::RSCoverageFilterDrawable drawable;
    EXPECT_FALSE(drawable.RenderWithDRM(nullptr, nullptr));
}

/**
 * @tc.name: CoverageFilterNullNGFilterCheck
 * @tc.desc: A drawing filter without an NG render filter is not treated as a pixel stretch.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageFilterNullNGFilterCheck, TestSize.Level1)
{
    auto drawingFilter = std::make_shared<RSDrawingFilter>();
    Drawing::RectI snapshotRect;
    Drawing::RectI drawRect;
    EXPECT_FALSE(DrawableV2::RSEffectDrawableUtils::ApplyCoverageFilterRects(
        nullptr, nullptr, drawingFilter, snapshotRect, drawRect));
}

/**
 * @tc.name: CoverageFilterChainedUsesDefaultRects
 * @tc.desc: Chained coverage filters skip custom pixel stretch rects and fall back to base CalcFilterRects.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageFilterChainedUsesDefaultRects, TestSize.Level1)
{
    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    auto blurFilter = RSNGRenderFilterBase::Create(RSNGEffectType::BLUR);
    ASSERT_NE(psFilter, nullptr);
    ASSERT_NE(blurFilter, nullptr);
    psFilter->Setter<PixelStretchRightRenderTag>(10.f);
    psFilter->nextEffect_ = blurFilter;

    auto drawingFilter = std::make_shared<RSDrawingFilter>();
    drawingFilter->SetNGRenderFilter(psFilter);
    DrawableV2::RSCoverageFilterDrawable drawable;
    drawable.renderFilter_ = drawingFilter;

    auto surface = Drawing::Surface::MakeRasterN32Premul(200, 200);
    ASSERT_NE(surface, nullptr);
    auto canvas = surface->GetCanvas();
    ASSERT_NE(canvas, nullptr);
    Drawing::Rect rect(0.f, 0.f, 100.f, 100.f);
    Drawing::RectI snapshotRect;
    Drawing::RectI drawRect;
    EXPECT_FALSE(DrawableV2::RSEffectDrawableUtils::ApplyCoverageFilterRects(
        canvas.get(), &rect, drawingFilter, snapshotRect, drawRect));

    drawable.CalcFilterRects(canvas.get(), &rect, snapshotRect, drawRect);
    EXPECT_EQ(snapshotRect, Drawing::RectI(0, 0, 100, 100));
    EXPECT_EQ(drawRect, Drawing::RectI(0, 0, 100, 100));
}

/**
 * @tc.name: CoverageFilterOnSyncResetsFilter
 * @tc.desc: OnSync drops stagingFilter_ when fused skip is active so stale references are not kept.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageFilterOnSyncResetsFilter, TestSize.Level1)
{
    DrawableV2::RSCoverageFilterDrawable drawable;
    drawable.stagingFilter_ = std::make_shared<RSDrawingFilter>();
    drawable.needSync_ = true;
    drawable.SetFusedSkip(true);
    drawable.OnSync();
    EXPECT_EQ(drawable.stagingFilter_, nullptr);
    EXPECT_TRUE(drawable.IsFusedSkip());
    EXPECT_TRUE(drawable.skipDraw_);
}

/**
 * @tc.name: CoverageFilterOnDrawStretchGuards
 * @tc.desc: OnDraw with an active pixel stretch guards against null canvas, null rect, and failed rect calc.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageFilterOnDrawStretchGuards, TestSize.Level1)
{
    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(psFilter, nullptr);
    psFilter->Setter<PixelStretchRightRenderTag>(10.f);
    auto drawingFilter = std::make_shared<RSDrawingFilter>();
    drawingFilter->SetNGRenderFilter(psFilter);
    drawingFilter->OnSync();
    ASSERT_NE(drawingFilter->visualEffectContainer_, nullptr);

    DrawableV2::RSCoverageFilterDrawable drawable;
    drawable.renderFilter_ = drawingFilter;
    ASSERT_TRUE(RSNGRenderFilterHelper::IsPixelStretchValid(psFilter));

    Drawing::Rect rect(0.f, 0.f, 100.f, 100.f);
    drawable.OnDraw(nullptr, &rect);

    auto surface = Drawing::Surface::MakeRasterN32Premul(100, 100);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas paintCanvas(surface.get());
    drawable.OnDraw(&paintCanvas, nullptr);
    for (auto& filter : drawingFilter->visualEffectContainer_->GetFilters()) {
        EXPECT_FLOAT_EQ(filter->GetCanvasInfo().geoWidth, 0.0f);
        EXPECT_FLOAT_EQ(filter->GetCanvasInfo().geoHeight, 0.0f);
    }

    // Singular matrix clears snapshot/draw rects so DrawFilter skips rendering.
    paintCanvas.Scale(0.f, 1.f);
    Drawing::RectI snapshotRect;
    Drawing::RectI drawRect;
    drawable.CalcFilterRects(&paintCanvas, &rect, snapshotRect, drawRect);
    EXPECT_TRUE(snapshotRect.IsEmpty());
    EXPECT_TRUE(drawRect.IsEmpty());
    drawable.OnDraw(&paintCanvas, &rect);
    for (auto& filter : drawingFilter->visualEffectContainer_->GetFilters()) {
        EXPECT_TRUE(filter->GetCanvasInfo().materialDst.IsEmpty());
    }
}

/**
 * @tc.name: CoverageFilterOnDrawStretchRenders
 * @tc.desc: OnDraw with a valid pixel stretch computes rects, updates filter geometry, and renders the filter.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageFilterOnDrawStretchRenders, TestSize.Level1)
{
    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(psFilter, nullptr);
    psFilter->Setter<PixelStretchRightRenderTag>(10.f);
    auto drawingFilter = std::make_shared<RSDrawingFilter>();
    drawingFilter->SetNGRenderFilter(psFilter);
    drawingFilter->OnSync();
    ASSERT_NE(drawingFilter->visualEffectContainer_, nullptr);

    DrawableV2::RSCoverageFilterDrawable drawable;
    drawable.renderFilter_ = drawingFilter;
    ASSERT_TRUE(RSNGRenderFilterHelper::IsPixelStretchValid(psFilter));

    auto surface = Drawing::Surface::MakeRasterN32Premul(200, 200);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas paintCanvas(surface.get());
    paintCanvas.SetDisableFilterCache(true);
    Drawing::Rect rect(0.f, 0.f, 100.f, 100.f);
    drawable.OnDraw(&paintCanvas, &rect);
    for (auto& filter : drawingFilter->visualEffectContainer_->GetFilters()) {
        EXPECT_FLOAT_EQ(filter->GetCanvasInfo().geoWidth, 100.0f);
        EXPECT_FLOAT_EQ(filter->GetCanvasInfo().geoHeight, 100.0f);
    }
}

namespace {
constexpr int32_t OVERSHRINK_SURFACE_SIZE = 100;
constexpr int32_t OVERSHRINK_SAMPLE_X = 50;
constexpr int32_t OVERSHRINK_SAMPLE_Y = 50;
constexpr int32_t OVERSHRINK_EDGE_STRIP_WIDTH = 10;
constexpr int32_t OVERSHRINK_STRETCHED_X = 15;
constexpr uint32_t TRANSLUCENT_ALPHA = 0x80;
constexpr uint32_t FULL_CHANNEL = 0xFF;
constexpr uint32_t DARK_GRAY_COLOR = 0xFF323232;
constexpr uint32_t LIGHT_GRAY_COLOR = 0xFFC8C8C8;

std::shared_ptr<Drawing::Surface> MakeTransparentStretchTestSurface()
{
    auto surface = Drawing::Surface::MakeRasterN32Premul(OVERSHRINK_SURFACE_SIZE, OVERSHRINK_SURFACE_SIZE);
    if (!surface || !surface->GetCanvas()) {
        return nullptr;
    }
    auto canvas = surface->GetCanvas();
    canvas->Clear(Drawing::Color::COLOR_TRANSPARENT);
    Drawing::Brush brush;
    brush.SetBlendMode(Drawing::BlendMode::SRC);
    brush.SetColor(Drawing::Color::ColorQuadSetARGB(TRANSLUCENT_ALPHA, FULL_CHANNEL, 0, 0));
    canvas->AttachBrush(brush);
    canvas->DrawRect(Drawing::Rect(0.f, 0.f, OVERSHRINK_SURFACE_SIZE, OVERSHRINK_SURFACE_SIZE));
    canvas->DetachBrush();

    brush.SetColor(Drawing::Color::ColorQuadSetARGB(FULL_CHANNEL, 0, 0, FULL_CHANNEL));
    canvas->AttachBrush(brush);
    canvas->DrawRect(Drawing::Rect(0.f, 0.f, OVERSHRINK_EDGE_STRIP_WIDTH, OVERSHRINK_SURFACE_SIZE));
    canvas->DrawRect(Drawing::Rect(
        OVERSHRINK_SURFACE_SIZE - OVERSHRINK_EDGE_STRIP_WIDTH, 0.f, OVERSHRINK_SURFACE_SIZE, OVERSHRINK_SURFACE_SIZE));
    canvas->DetachBrush();
    return surface;
}

uint32_t ReadSurfacePixelAt(
    const std::shared_ptr<Drawing::Surface>& surface, int32_t width, int32_t height, int32_t x, int32_t y)
{
    auto snapshot = surface->GetImageSnapshot();
    if (!snapshot) {
        return 0;
    }
    std::vector<uint32_t> pixels(static_cast<size_t>(width) * height, 0);
    Drawing::ImageInfo info(width, height,
        Drawing::ColorType::COLORTYPE_RGBA_8888, Drawing::AlphaType::ALPHATYPE_PREMUL);
    if (!snapshot->ReadPixels(info, pixels.data(), width * sizeof(uint32_t), 0, 0)) {
        return 0;
    }
    return pixels[static_cast<size_t>(y) * width + x];
}

uint32_t ReadSurfacePixel(const std::shared_ptr<Drawing::Surface>& surface, int32_t x, int32_t y)
{
    return ReadSurfacePixelAt(surface, OVERSHRINK_SURFACE_SIZE, OVERSHRINK_SURFACE_SIZE, x, y);
}

class OffscreenFailPaintCanvas final : public RSPaintFilterCanvas {
public:
    explicit OffscreenFailPaintCanvas(Drawing::Surface* surface) : RSPaintFilterCanvas(surface) {}

    Drawing::Surface* GetSurface() const override
    {
        return surfaceQueryCount_++ == 0 ? RSPaintFilterCanvas::GetSurface() : &unbackedSurface_;
    }

    int GetSurfaceQueryCount() const
    {
        return surfaceQueryCount_;
    }

private:
    mutable int surfaceQueryCount_ = 0;
    mutable Drawing::Surface unbackedSurface_;
};

void DrawPixelStretchOnSurface(
    const std::shared_ptr<Drawing::Surface>& surface, float left, float top, float right, float bottom)
{
    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(psFilter, nullptr);
    psFilter->Setter<PixelStretchLeftRenderTag>(left);
    psFilter->Setter<PixelStretchTopRenderTag>(top);
    psFilter->Setter<PixelStretchRightRenderTag>(right);
    psFilter->Setter<PixelStretchBottomRenderTag>(bottom);
    psFilter->Setter<PixelStretchTileModeRenderTag>(static_cast<int32_t>(Drawing::TileMode::CLAMP));
    auto drawingFilter = std::make_shared<RSDrawingFilter>();
    drawingFilter->SetNGRenderFilter(psFilter);
    drawingFilter->OnSync();

    DrawableV2::RSCoverageFilterDrawable drawable;
    drawable.renderFilter_ = drawingFilter;
    ASSERT_TRUE(RSNGRenderFilterHelper::IsPixelStretchValid(psFilter));

    RSPaintFilterCanvas paintCanvas(surface.get());
    paintCanvas.SetDisableFilterCache(true);
    Drawing::Rect rect(0.f, 0.f, OVERSHRINK_SURFACE_SIZE, OVERSHRINK_SURFACE_SIZE);
    drawable.OnDraw(&paintCanvas, &rect);
}

std::shared_ptr<Drawing::Surface> MakeOpaqueGrayStripeSurface()
{
    auto surface = Drawing::Surface::MakeRasterN32Premul(OVERSHRINK_SURFACE_SIZE, OVERSHRINK_SURFACE_SIZE);
    if (!surface || !surface->GetCanvas()) {
        return nullptr;
    }
    auto canvas = surface->GetCanvas();
    Drawing::Brush brush;
    brush.SetBlendMode(Drawing::BlendMode::SRC);
    brush.SetColor(DARK_GRAY_COLOR);
    canvas->AttachBrush(brush);
    canvas->DrawRect(Drawing::Rect(0.f, 0.f, OVERSHRINK_SAMPLE_X, OVERSHRINK_SURFACE_SIZE));
    canvas->DetachBrush();
    brush.SetColor(LIGHT_GRAY_COLOR);
    canvas->AttachBrush(brush);
    canvas->DrawRect(Drawing::Rect(OVERSHRINK_SAMPLE_X, 0.f, OVERSHRINK_SURFACE_SIZE, OVERSHRINK_SURFACE_SIZE));
    canvas->DetachBrush();
    return surface;
}

std::vector<uint32_t> ReadSurfacePixels(const std::shared_ptr<Drawing::Surface>& surface)
{
    auto snapshot = surface->GetImageSnapshot();
    if (!snapshot) {
        return {};
    }
    std::vector<uint32_t> pixels(static_cast<size_t>(OVERSHRINK_SURFACE_SIZE) * OVERSHRINK_SURFACE_SIZE, 0);
    Drawing::ImageInfo info(OVERSHRINK_SURFACE_SIZE, OVERSHRINK_SURFACE_SIZE,
        Drawing::ColorType::COLORTYPE_RGBA_8888, Drawing::AlphaType::ALPHATYPE_PREMUL);
    if (!snapshot->ReadPixels(info, pixels.data(), OVERSHRINK_SURFACE_SIZE * sizeof(uint32_t), 0, 0)) {
        return {};
    }
    return pixels;
}

std::shared_ptr<RSNGRenderPixelStretchFilter> MakePixelStretchFilter(
    float left, float top, float right, float bottom)
{
    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    if (!psFilter) {
        return nullptr;
    }
    psFilter->Setter<PixelStretchLeftRenderTag>(left);
    psFilter->Setter<PixelStretchTopRenderTag>(top);
    psFilter->Setter<PixelStretchRightRenderTag>(right);
    psFilter->Setter<PixelStretchBottomRenderTag>(bottom);
    psFilter->Setter<PixelStretchTileModeRenderTag>(static_cast<int32_t>(Drawing::TileMode::CLAMP));
    return psFilter;
}

void DrawCoverageNGFilterOnSurface(
    const std::shared_ptr<Drawing::Surface>& surface, const std::shared_ptr<RSNGRenderFilterBase>& ngFilter)
{
    auto drawingFilter = std::make_shared<RSDrawingFilter>();
    drawingFilter->SetNGRenderFilter(ngFilter);
    drawingFilter->OnSync();

    DrawableV2::RSCoverageFilterDrawable drawable;
    drawable.renderFilter_ = drawingFilter;

    RSPaintFilterCanvas paintCanvas(surface.get());
    paintCanvas.SetDisableFilterCache(true);
    Drawing::Rect rect(0.f, 0.f, OVERSHRINK_SURFACE_SIZE, OVERSHRINK_SURFACE_SIZE);
    drawable.OnDraw(&paintCanvas, &rect);
}
} // namespace

/**
 * @tc.name: CoverageStretchOvershrinkWidthKeepsAlpha
 * @tc.desc: Overshrinking horizontally skips redrawing so a transparent surface keeps its original center alpha.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageStretchOvershrinkWidthKeepsAlpha, TestSize.Level1)
{
    if (!RSSystemProperties::GetBlurEnabled()) {
        GTEST_SKIP() << "blur disabled at runtime";
    }
    auto surface = MakeTransparentStretchTestSurface();
    ASSERT_NE(surface, nullptr);
    const uint32_t initialCenter = ReadSurfacePixel(surface, OVERSHRINK_SAMPLE_X, OVERSHRINK_SAMPLE_Y);
    ASSERT_EQ((initialCenter >> 24) & FULL_CHANNEL, TRANSLUCENT_ALPHA);

    constexpr float overshrink = -60.f;
    DrawPixelStretchOnSurface(surface, overshrink, 0.f, overshrink, 0.f);
    const uint32_t afterCenter = ReadSurfacePixel(surface, OVERSHRINK_SAMPLE_X, OVERSHRINK_SAMPLE_Y);
    EXPECT_EQ((afterCenter >> 24) & FULL_CHANNEL, TRANSLUCENT_ALPHA);
}

/**
 * @tc.name: CoverageStretchOvershrinkHeightKeepsAlpha
 * @tc.desc: Overshrinking vertically skips redrawing so a transparent surface keeps its original center alpha.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageStretchOvershrinkHeightKeepsAlpha, TestSize.Level1)
{
    if (!RSSystemProperties::GetBlurEnabled()) {
        GTEST_SKIP() << "blur disabled at runtime";
    }
    auto surface = MakeTransparentStretchTestSurface();
    ASSERT_NE(surface, nullptr);
    const uint32_t initialCenter = ReadSurfacePixel(surface, OVERSHRINK_SAMPLE_X, OVERSHRINK_SAMPLE_Y);
    ASSERT_EQ((initialCenter >> 24) & FULL_CHANNEL, TRANSLUCENT_ALPHA);

    constexpr float overshrink = -60.f;
    DrawPixelStretchOnSurface(surface, 0.f, overshrink, 0.f, overshrink);
    const uint32_t afterCenter = ReadSurfacePixel(surface, OVERSHRINK_SAMPLE_X, OVERSHRINK_SAMPLE_Y);
    EXPECT_EQ((afterCenter >> 24) & FULL_CHANNEL, TRANSLUCENT_ALPHA);
}

/**
 * @tc.name: CoverageStretchNormalShrinkDrawsEdgesAndCenter
 * @tc.desc: A valid negative stretch stretches the opaque edge strip inward and draws back over the center.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageStretchNormalShrinkDrawsEdgesAndCenter, TestSize.Level1)
{
    if (!RSSystemProperties::GetBlurEnabled()) {
        GTEST_SKIP() << "blur disabled at runtime";
    }
    auto surface = MakeTransparentStretchTestSurface();
    ASSERT_NE(surface, nullptr);
    const uint32_t edgePixel = ReadSurfacePixel(surface, 0, OVERSHRINK_SAMPLE_Y);
    const uint32_t initialCenter = ReadSurfacePixel(surface, OVERSHRINK_SAMPLE_X, OVERSHRINK_SAMPLE_Y);
    ASSERT_EQ((initialCenter >> 24) & FULL_CHANNEL, TRANSLUCENT_ALPHA);

    constexpr float normalShrink = -20.f;
    DrawPixelStretchOnSurface(surface, normalShrink, 0.f, normalShrink, 0.f);
    EXPECT_EQ(ReadSurfacePixel(surface, OVERSHRINK_STRETCHED_X, OVERSHRINK_SAMPLE_Y), edgePixel);
    const uint32_t afterCenter = ReadSurfacePixel(surface, OVERSHRINK_SAMPLE_X, OVERSHRINK_SAMPLE_Y);
    EXPECT_GT((afterCenter >> 24) & FULL_CHANNEL, TRANSLUCENT_ALPHA);
}

/**
 * @tc.name: CoverageFilterFusedSkipTransitionsBeforeAndAfterSync
 * @tc.desc: Prepare validity reflects staging fused skip before OnSync while OnDraw uses the synced skipDraw_ state.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageFilterFusedSkipTransitionsBeforeAndAfterSync, TestSize.Level1)
{
    RSRenderNode node(1);
    auto& properties = node.GetMutableRenderProperties();
    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(psFilter, nullptr);
    psFilter->Setter<PixelStretchRightRenderTag>(10.f);
    properties.SetCoverageNGFilter(psFilter);
    properties.GetEffectProperties().GenerateCoverageFilter();

    auto drawable = std::make_shared<DrawableV2::RSCoverageFilterDrawable>();
    ASSERT_TRUE(drawable->OnUpdate(node));
    node.GetDrawableVec(__func__)[static_cast<int8_t>(RSDrawableSlot::COVERAGE_FILTER)] = drawable;
    EXPECT_TRUE(node.IsCoverageFilterValid());
    drawable->OnSync();
    EXPECT_FALSE(drawable->skipDraw_);

    // Independent -> fused: Prepare sees fused skip immediately before OnSync; OnDraw skips after OnSync.
    drawable->SetFusedSkip(true);
    EXPECT_FALSE(node.IsCoverageFilterValid());
    EXPECT_FALSE(drawable->skipDraw_);
    drawable->OnSync();
    EXPECT_TRUE(drawable->skipDraw_);

    auto surface = Drawing::Surface::MakeRasterN32Premul(
        OVERSHRINK_SURFACE_SIZE + OVERSHRINK_SURFACE_SIZE, OVERSHRINK_SURFACE_SIZE + OVERSHRINK_SURFACE_SIZE);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas paintCanvas(surface.get());
    paintCanvas.SetDisableFilterCache(true);
    Drawing::Rect rect(0.f, 0.f, OVERSHRINK_SURFACE_SIZE, OVERSHRINK_SURFACE_SIZE);
    auto drawingFilter = std::static_pointer_cast<RSDrawingFilter>(drawable->renderFilter_);
    ASSERT_NE(drawingFilter, nullptr);
    ASSERT_NE(drawingFilter->visualEffectContainer_, nullptr);
    drawable->OnDraw(&paintCanvas, &rect);
    const auto& skippedFilters = drawingFilter->visualEffectContainer_->GetFilters();
    ASSERT_EQ(skippedFilters.size(), 1U);
    ASSERT_NE(skippedFilters[0], nullptr);
    EXPECT_FLOAT_EQ(skippedFilters[0]->GetCanvasInfo().geoWidth, 0.f);

    // Fused -> independent: OnUpdate clears staging skip so Prepare sees valid immediately before OnSync.
    properties.GetEffectProperties().GenerateCoverageFilter();
    ASSERT_TRUE(drawable->OnUpdate(node));
    EXPECT_TRUE(node.IsCoverageFilterValid());
    EXPECT_TRUE(drawable->skipDraw_);
    drawable->OnSync();
    EXPECT_FALSE(drawable->skipDraw_);

    drawingFilter = std::static_pointer_cast<RSDrawingFilter>(drawable->renderFilter_);
    ASSERT_NE(drawingFilter, nullptr);
    ASSERT_NE(drawingFilter->visualEffectContainer_, nullptr);
    drawable->OnDraw(&paintCanvas, &rect);
    const auto& drawnFilters = drawingFilter->visualEffectContainer_->GetFilters();
    ASSERT_EQ(drawnFilters.size(), 1U);
    ASSERT_NE(drawnFilters[0], nullptr);
    EXPECT_FLOAT_EQ(drawnFilters[0]->GetCanvasInfo().geoWidth, static_cast<float>(OVERSHRINK_SURFACE_SIZE));
}

/**
 * @tc.name: CoverageStretchOvershrinkChainedTailMatchesSoloTail
 * @tc.desc: Overshrunk head pixel stretch preserves subsequent chained effects in native coverage chains.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageStretchOvershrinkChainedTailMatchesSoloTail, TestSize.Level1)
{
    if (!RSSystemProperties::GetBlurEnabled()) {
        GTEST_SKIP() << "blur disabled at runtime";
    }
    auto soloTailSurface = MakeOpaqueGrayStripeSurface();
    auto chainedSurface = MakeOpaqueGrayStripeSurface();
    auto soloOvershrinkSurface = MakeOpaqueGrayStripeSurface();
    ASSERT_NE(soloTailSurface, nullptr);
    ASSERT_NE(chainedSurface, nullptr);
    ASSERT_NE(soloOvershrinkSurface, nullptr);
    const auto origPixels = ReadSurfacePixels(soloTailSurface);
    ASSERT_FALSE(origPixels.empty());

    constexpr float tailRightShrink = -30.f;
    auto zeroHead = MakePixelStretchFilter(0.f, 0.f, 0.f, 0.f);
    auto soloTail = MakePixelStretchFilter(0.f, 0.f, tailRightShrink, 0.f);
    ASSERT_NE(zeroHead, nullptr);
    ASSERT_NE(soloTail, nullptr);
    zeroHead->nextEffect_ = soloTail;
    DrawCoverageNGFilterOnSurface(soloTailSurface, zeroHead);
    const auto tailPixels = ReadSurfacePixels(soloTailSurface);
    ASSERT_EQ(tailPixels.size(), origPixels.size());
    EXPECT_NE(tailPixels, origPixels);

    constexpr float overshrink = -60.f;
    auto chainedHead = MakePixelStretchFilter(overshrink, 0.f, overshrink, 0.f);
    auto chainedTail = MakePixelStretchFilter(0.f, 0.f, tailRightShrink, 0.f);
    ASSERT_NE(chainedHead, nullptr);
    ASSERT_NE(chainedTail, nullptr);
    chainedHead->nextEffect_ = chainedTail;
    DrawCoverageNGFilterOnSurface(chainedSurface, chainedHead);
    EXPECT_EQ(ReadSurfacePixels(chainedSurface), tailPixels);

    auto soloOvershrink = MakePixelStretchFilter(overshrink, 0.f, overshrink, 0.f);
    ASSERT_NE(soloOvershrink, nullptr);
    DrawCoverageNGFilterOnSurface(soloOvershrinkSurface, soloOvershrink);
    EXPECT_EQ(ReadSurfacePixels(soloOvershrinkSurface), origPixels);
}

/**
 * @tc.name: ApplyCoverageFilterRectsGuardBranches
 * @tc.desc: Exercise filter, validity, null-arg, and failed-calc guard branches in ApplyCoverageFilterRects.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, ApplyCoverageFilterRectsGuardBranches, TestSize.Level1)
{
    class NonDrawingTestFilter final : public RSFilter {};
    Drawing::Rect rect(0.f, 0.f, 100.f, 100.f);
    Drawing::RectI snapshotRect(1, 1, 10, 10);
    Drawing::RectI drawRect(1, 1, 10, 10);

    EXPECT_FALSE(DrawableV2::RSEffectDrawableUtils::ApplyCoverageFilterRects(
        nullptr, nullptr, nullptr, snapshotRect, drawRect));
    EXPECT_FALSE(DrawableV2::RSEffectDrawableUtils::ApplyCoverageFilterRects(
        nullptr, nullptr, std::make_shared<NonDrawingTestFilter>(), snapshotRect, drawRect));

    auto invalidPs = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(invalidPs, nullptr);
    invalidPs->Setter<PixelStretchLeftRenderTag>(-5.f);
    invalidPs->Setter<PixelStretchRightRenderTag>(5.f);
    auto invalidFilter = std::make_shared<RSDrawingFilter>();
    invalidFilter->SetNGRenderFilter(invalidPs);
    EXPECT_FALSE(DrawableV2::RSEffectDrawableUtils::ApplyCoverageFilterRects(
        nullptr, nullptr, invalidFilter, snapshotRect, drawRect));

    auto validPs = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(validPs, nullptr);
    validPs->Setter<PixelStretchRightRenderTag>(10.f);
    auto validFilter = std::make_shared<RSDrawingFilter>();
    validFilter->SetNGRenderFilter(validPs);

    auto surface = Drawing::Surface::MakeRasterN32Premul(200, 200);
    ASSERT_NE(surface, nullptr);
    auto canvas = surface->GetCanvas();
    ASSERT_NE(canvas, nullptr);

    snapshotRect = Drawing::RectI(1, 1, 10, 10);
    drawRect = Drawing::RectI(1, 1, 10, 10);
    EXPECT_TRUE(DrawableV2::RSEffectDrawableUtils::ApplyCoverageFilterRects(
        nullptr, &rect, validFilter, snapshotRect, drawRect));
    EXPECT_TRUE(snapshotRect.IsEmpty());
    EXPECT_TRUE(drawRect.IsEmpty());

    snapshotRect = Drawing::RectI(1, 1, 10, 10);
    drawRect = Drawing::RectI(1, 1, 10, 10);
    EXPECT_TRUE(DrawableV2::RSEffectDrawableUtils::ApplyCoverageFilterRects(
        canvas.get(), nullptr, validFilter, snapshotRect, drawRect));
    EXPECT_TRUE(snapshotRect.IsEmpty());
    EXPECT_TRUE(drawRect.IsEmpty());

    canvas->Save();
    canvas->Rotate(45.f);
    snapshotRect = Drawing::RectI(1, 1, 10, 10);
    drawRect = Drawing::RectI(1, 1, 10, 10);
    EXPECT_TRUE(DrawableV2::RSEffectDrawableUtils::ApplyCoverageFilterRects(
        canvas.get(), &rect, validFilter, snapshotRect, drawRect));
    EXPECT_TRUE(snapshotRect.IsEmpty());
    EXPECT_TRUE(drawRect.IsEmpty());
    canvas->Restore();
}

/**
 * @tc.name: CalcPixelStretchRectsRotationAndAxisBranches
 * @tc.desc: Exercise disjoint clip, invalid scaledBounds, 2x+90deg/270deg rotation, and per-axis positive branches.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CalcPixelStretchRectsRotationAndAxisBranches, TestSize.Level1)
{
    auto surface = Drawing::Surface::MakeRasterN32Premul(200, 200);
    ASSERT_NE(surface, nullptr);
    auto canvas = surface->GetCanvas();
    ASSERT_NE(canvas, nullptr);

    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(psFilter, nullptr);
    psFilter->Setter<PixelStretchRightRenderTag>(10.f);
    auto filter = std::make_shared<RSDrawingFilter>();
    filter->SetNGRenderFilter(psFilter);

    Drawing::RectI snapshotRect;
    Drawing::RectI drawRect;
    EXPECT_FALSE(DrawableV2::RSEffectDrawableUtils::CalcPixelStretchRects(
        *canvas, Drawing::Rect(300.f, 300.f, 400.f, 400.f), filter, snapshotRect, drawRect));

    auto overshrinkPs = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(overshrinkPs, nullptr);
    overshrinkPs->Setter<PixelStretchLeftRenderTag>(-60.f);
    overshrinkPs->Setter<PixelStretchRightRenderTag>(-60.f);
    auto overshrinkFilter = std::make_shared<RSDrawingFilter>();
    overshrinkFilter->SetNGRenderFilter(overshrinkPs);
    EXPECT_FALSE(DrawableV2::RSEffectDrawableUtils::CalcPixelStretchRects(
        *canvas, Drawing::Rect(0.f, 0.f, 100.f, 100.f), overshrinkFilter, snapshotRect, drawRect));

    canvas->Save();
    Drawing::Matrix scaled90;
    scaled90.SetMatrix(0.f, -2.f, 100.f, 2.f, 0.f, 0.f, 0.f, 0.f, 1.f);
    canvas->SetMatrix(scaled90);
    EXPECT_FALSE(DrawableV2::RSEffectDrawableUtils::CalcPixelStretchRects(
        *canvas, Drawing::Rect(0.f, 0.f, 100.f, 100.f), filter, snapshotRect, drawRect));
    canvas->Restore();

    canvas->Save();
    canvas->Rotate(270.f, 50.f, 50.f);
    EXPECT_TRUE(DrawableV2::RSEffectDrawableUtils::CalcPixelStretchRects(
        *canvas, Drawing::Rect(0.f, 0.f, 100.f, 100.f), filter, snapshotRect, drawRect));
    canvas->Restore();

    auto negPs = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    negPs->Setter<PixelStretchLeftRenderTag>(-10.f);
    auto negFilter = std::make_shared<RSDrawingFilter>();
    negFilter->SetNGRenderFilter(negPs);
    EXPECT_TRUE(DrawableV2::RSEffectDrawableUtils::CalcPixelStretchRects(
        *canvas, Drawing::Rect(20.f, 20.f, 120.f, 120.f), negFilter, snapshotRect, drawRect));
    EXPECT_EQ(drawRect, Drawing::RectI(20, 20, 119, 119));

    auto topPs = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    topPs->Setter<PixelStretchTopRenderTag>(10.f);
    auto topFilter = std::make_shared<RSDrawingFilter>();
    topFilter->SetNGRenderFilter(topPs);
    EXPECT_TRUE(DrawableV2::RSEffectDrawableUtils::CalcPixelStretchRects(
        *canvas, Drawing::Rect(20.f, 20.f, 120.f, 120.f), topFilter, snapshotRect, drawRect));
    EXPECT_EQ(drawRect, Drawing::RectI(20, 10, 119, 119));

    auto bottomPs = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    bottomPs->Setter<PixelStretchBottomRenderTag>(10.f);
    auto bottomFilter = std::make_shared<RSDrawingFilter>();
    bottomFilter->SetNGRenderFilter(bottomPs);
    EXPECT_TRUE(DrawableV2::RSEffectDrawableUtils::CalcPixelStretchRects(
        *canvas, Drawing::Rect(20.f, 20.f, 120.f, 120.f), bottomFilter, snapshotRect, drawRect));
    EXPECT_EQ(drawRect, Drawing::RectI(20, 20, 119, 129));
}

/**
 * @tc.name: CalcPixelStretchRectsInvertedClipBoundsReturnsFalse
 * @tc.desc: Empty device clip produces inverted clipBounds rejected by clipBounds.IsValid.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CalcPixelStretchRectsInvertedClipBoundsReturnsFalse, TestSize.Level1)
{
    auto surface = Drawing::Surface::MakeRasterN32Premul(200, 200);
    ASSERT_NE(surface, nullptr);
    auto canvas = surface->GetCanvas();
    ASSERT_NE(canvas, nullptr);

    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(psFilter, nullptr);
    psFilter->Setter<PixelStretchRightRenderTag>(10.f);
    auto filter = std::make_shared<RSDrawingFilter>();
    filter->SetNGRenderFilter(psFilter);

    Drawing::RectI snapshotRect;
    Drawing::RectI drawRect;
    EXPECT_FALSE(DrawableV2::RSEffectDrawableUtils::CalcPixelStretchRects(
        *canvas, Drawing::Rect(-10.f, -10.f, 0.f, 0.f), filter, snapshotRect, drawRect));
}

/**
 * @tc.name: CoverageFilterOnDrawUsesSyncedBoundsRectOverFrameRect
 * @tc.desc: RSCoverageFilterDrawable::OnDraw uses boundsRect_ synced from OnUpdate/OnSync instead of frame rect.
 * @tc.type: FUNC
 * @tc.require: issue26800
 */
HWTEST_F(RSFilterDrawableTest, CoverageFilterOnDrawUsesSyncedBoundsRectOverFrameRect, TestSize.Level1)
{
    RSRenderNode node(1);
    auto& properties = node.GetMutableRenderProperties();
    properties.SetBounds({ 0.f, 0.f, 100.f, 80.f });
    properties.SetFrame({ 0.f, 0.f, 50.f, 40.f });

    auto psFilter = std::static_pointer_cast<RSNGRenderPixelStretchFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::PIXEL_STRETCH));
    ASSERT_NE(psFilter, nullptr);
    psFilter->Setter<PixelStretchRightRenderTag>(-60.f);
    properties.SetCoverageNGFilter(psFilter);
    properties.GetEffectProperties().GenerateCoverageFilter();

    auto drawable = std::make_shared<DrawableV2::RSCoverageFilterDrawable>();
    ASSERT_TRUE(drawable->OnUpdate(node));
    EXPECT_TRUE(drawable->stagingBoundsRect_ == RectF(0.f, 0.f, 100.f, 80.f));
    EXPECT_TRUE(drawable->boundsRect_.IsEmpty());

    drawable->OnSync();
    EXPECT_TRUE(drawable->boundsRect_ == RectF(0.f, 0.f, 100.f, 80.f));

    auto surface = Drawing::Surface::MakeRasterN32Premul(200, 200);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas paintCanvas(surface.get());
    paintCanvas.SetDisableFilterCache(true);
    Drawing::Rect frameRect(0.f, 0.f, 50.f, 40.f);
    drawable->OnDraw(&paintCanvas, &frameRect);

    auto drawingFilter = std::static_pointer_cast<RSDrawingFilter>(drawable->renderFilter_);
    ASSERT_NE(drawingFilter, nullptr);
    ASSERT_NE(drawingFilter->visualEffectContainer_, nullptr);
    const auto& initialFilters = drawingFilter->visualEffectContainer_->GetFilters();
    ASSERT_EQ(initialFilters.size(), 1U);
    ASSERT_NE(initialFilters[0], nullptr);
    EXPECT_FLOAT_EQ(initialFilters[0]->GetCanvasInfo().geoWidth, 100.f);
    EXPECT_FLOAT_EQ(initialFilters[0]->GetCanvasInfo().geoHeight, 80.f);

    properties.SetBounds({ 0.f, 0.f, 120.f, 90.f });
    properties.GetEffectProperties().GenerateCoverageFilter();
    ASSERT_TRUE(drawable->OnUpdate(node));
    EXPECT_TRUE(drawable->stagingBoundsRect_ == RectF(0.f, 0.f, 120.f, 90.f));
    EXPECT_TRUE(drawable->boundsRect_ == RectF(0.f, 0.f, 100.f, 80.f));

    drawable->OnSync();
    EXPECT_TRUE(drawable->boundsRect_ == RectF(0.f, 0.f, 120.f, 90.f));
    drawable->OnDraw(&paintCanvas, &frameRect);

    drawingFilter = std::static_pointer_cast<RSDrawingFilter>(drawable->renderFilter_);
    ASSERT_NE(drawingFilter, nullptr);
    ASSERT_NE(drawingFilter->visualEffectContainer_, nullptr);
    const auto& updatedFilters = drawingFilter->visualEffectContainer_->GetFilters();
    ASSERT_EQ(updatedFilters.size(), 1U);
    ASSERT_NE(updatedFilters[0], nullptr);
    EXPECT_FLOAT_EQ(updatedFilters[0]->GetCanvasInfo().geoWidth, 120.f);
    EXPECT_FLOAT_EQ(updatedFilters[0]->GetCanvasInfo().geoHeight, 90.f);

    RSDrawable::Vec drawableVec;
    drawableVec[static_cast<int8_t>(RSDrawableSlot::COVERAGE_FILTER)] = drawable;
    ModifierNG::ModifierDirtyTypes dirtyTypes;
    dirtyTypes.set(static_cast<size_t>(ModifierNG::RSModifierType::FRAME), true);
    auto dirtySlots = RSDrawable::CalculateDirtySlotsNG(dirtyTypes, drawableVec);
    EXPECT_TRUE(dirtySlots.count(RSDrawableSlot::COVERAGE_FILTER) > 0);
}

/**
 * @tc.name: CoverageStretchNearZeroSkipsDrawAndPreservesAlpha
 * @tc.desc: Near-zero pixel stretch (0.000005px) skips generation and draw so translucent content is not redrawn.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageStretchNearZeroSkipsDrawAndPreservesAlpha, TestSize.Level1)
{
    ASSERT_TRUE(RSSystemProperties::GetBlurEnabled());

    constexpr int32_t canvasWidth = 120;
    constexpr int32_t canvasHeight = 100;
    constexpr float nearZeroStretch = 0.000005f;
    constexpr float validStretch = 10.f;

    RSRenderNode node(1);
    auto& properties = node.GetMutableRenderProperties();
    properties.SetBounds(Vector4f(0.f, 0.f, OVERSHRINK_SURFACE_SIZE, OVERSHRINK_SURFACE_SIZE));
    properties.SetFrame(Vector4f(0.f, 0.f, OVERSHRINK_SURFACE_SIZE, OVERSHRINK_SURFACE_SIZE));
    auto nearZeroFilter = MakePixelStretchFilter(0.f, 0.f, nearZeroStretch, 0.f);
    ASSERT_NE(nearZeroFilter, nullptr);
    properties.SetCoverageNGFilter(nearZeroFilter);
    properties.UpdateFilter();
    EXPECT_EQ(properties.GetCoverageFilter(), nullptr);
    auto nearZeroDrawable = DrawableV2::RSCoverageFilterDrawable::OnGenerate(node);
    EXPECT_EQ(nearZeroDrawable, nullptr);

    auto makeTranslucentNodeSurface = [&]() {
        auto surface = Drawing::Surface::MakeRasterN32Premul(canvasWidth, canvasHeight);
        if (!surface || !surface->GetCanvas()) {
            return std::shared_ptr<Drawing::Surface>(nullptr);
        }
        auto canvas = surface->GetCanvas();
        canvas->Clear(Drawing::Color::COLOR_TRANSPARENT);
        Drawing::Brush brush;
        brush.SetBlendMode(Drawing::BlendMode::SRC);
        brush.SetColor(Drawing::Color::ColorQuadSetARGB(TRANSLUCENT_ALPHA, FULL_CHANNEL, 0, 0));
        canvas->AttachBrush(brush);
        canvas->DrawRect(Drawing::Rect(0.f, 0.f, OVERSHRINK_SURFACE_SIZE, OVERSHRINK_SURFACE_SIZE));
        canvas->DetachBrush();
        return surface;
    };

    auto nearZeroSurface = makeTranslucentNodeSurface();
    ASSERT_NE(nearZeroSurface, nullptr);
    ASSERT_EQ((ReadSurfacePixelAt(nearZeroSurface, canvasWidth, canvasHeight, 50, 50) >> 24) & FULL_CHANNEL,
        TRANSLUCENT_ALPHA);
    ASSERT_EQ((ReadSurfacePixelAt(nearZeroSurface, canvasWidth, canvasHeight, 105, 50) >> 24) & FULL_CHANNEL, 0u);

    Drawing::Rect rect(0.f, 0.f, OVERSHRINK_SURFACE_SIZE, OVERSHRINK_SURFACE_SIZE);
    if (nearZeroDrawable != nullptr) {
        nearZeroDrawable->OnSync();
        RSPaintFilterCanvas paintCanvas(nearZeroSurface.get());
        paintCanvas.SetDisableFilterCache(true);
        nearZeroDrawable->OnDraw(&paintCanvas, &rect);
    }
    EXPECT_EQ((ReadSurfacePixelAt(nearZeroSurface, canvasWidth, canvasHeight, 50, 50) >> 24) & FULL_CHANNEL,
        TRANSLUCENT_ALPHA);
    EXPECT_EQ((ReadSurfacePixelAt(nearZeroSurface, canvasWidth, canvasHeight, 105, 50) >> 24) & FULL_CHANNEL, 0u);

    auto validFilter = MakePixelStretchFilter(0.f, 0.f, validStretch, 0.f);
    ASSERT_NE(validFilter, nullptr);
    properties.SetCoverageNGFilter(validFilter);
    properties.UpdateFilter();
    EXPECT_NE(properties.GetCoverageFilter(), nullptr);
    auto validDrawable = DrawableV2::RSCoverageFilterDrawable::OnGenerate(node);
    ASSERT_NE(validDrawable, nullptr);

    auto validSurface = makeTranslucentNodeSurface();
    ASSERT_NE(validSurface, nullptr);
    validDrawable->OnSync();
    RSPaintFilterCanvas validCanvas(validSurface.get());
    validCanvas.SetDisableFilterCache(true);
    validDrawable->OnDraw(&validCanvas, &rect);
    EXPECT_GT((ReadSurfacePixelAt(validSurface, canvasWidth, canvasHeight, 50, 50) >> 24) & FULL_CHANNEL,
        TRANSLUCENT_ALPHA);
    EXPECT_EQ((ReadSurfacePixelAt(validSurface, canvasWidth, canvasHeight, 105, 50) >> 24) & FULL_CHANNEL,
        TRANSLUCENT_ALPHA);
}

/**
 * @tc.name: CoverageStretchOffscreenFailurePreservesVerticalLine
 * @tc.desc: When GE MakeSurface fails, draw is skipped so the vertical line stays in place and no band is stretched.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageStretchOffscreenFailurePreservesVerticalLine, TestSize.Level1)
{
    ASSERT_TRUE(RSSystemProperties::GetBlurEnabled());

    constexpr int32_t canvasWidth = 140;
    constexpr int32_t canvasHeight = 100;
    constexpr float rightStretch = 20.f;

    auto makeStripeSurface = [&]() {
        auto surface = Drawing::Surface::MakeRasterN32Premul(canvasWidth, canvasHeight);
        if (!surface || !surface->GetCanvas()) {
            return std::shared_ptr<Drawing::Surface>(nullptr);
        }
        auto canvas = surface->GetCanvas();
        canvas->Clear(Drawing::Color::COLOR_TRANSPARENT);
        Drawing::Brush brush;
        brush.SetBlendMode(Drawing::BlendMode::SRC);
        brush.SetColor(Drawing::Color::COLOR_RED);
        canvas->AttachBrush(brush);
        canvas->DrawRect(Drawing::Rect(0.f, 0.f, OVERSHRINK_SURFACE_SIZE, OVERSHRINK_SURFACE_SIZE));
        canvas->DetachBrush();
        brush.SetColor(Drawing::Color::COLOR_WHITE);
        canvas->AttachBrush(brush);
        canvas->DrawRect(Drawing::Rect(48.f, 0.f, 52.f, OVERSHRINK_SURFACE_SIZE));
        canvas->DetachBrush();
        return surface;
    };

    auto failSurface = makeStripeSurface();
    ASSERT_NE(failSurface, nullptr);
    const uint32_t expectedLine = ReadSurfacePixelAt(failSurface, canvasWidth, canvasHeight, 50, 50);
    const uint32_t expectedBody = ReadSurfacePixelAt(failSurface, canvasWidth, canvasHeight, 60, 50);
    const uint32_t expectedOutside = ReadSurfacePixelAt(failSurface, canvasWidth, canvasHeight, 110, 50);
    ASSERT_NE(expectedLine, expectedBody);
    ASSERT_EQ(expectedOutside, 0u);

    auto validFilter = MakePixelStretchFilter(0.f, 0.f, rightStretch, 0.f);
    ASSERT_NE(validFilter, nullptr);
    auto drawingFilter = std::make_shared<RSDrawingFilter>();
    drawingFilter->SetNGRenderFilter(validFilter);
    drawingFilter->OnSync();

    DrawableV2::RSCoverageFilterDrawable drawable;
    drawable.renderFilter_ = drawingFilter;
    OffscreenFailPaintCanvas failCanvas(failSurface.get());
    failCanvas.SetDisableFilterCache(true);
    Drawing::Rect rect(0.f, 0.f, OVERSHRINK_SURFACE_SIZE, OVERSHRINK_SURFACE_SIZE);
    drawable.OnDraw(&failCanvas, &rect);

    ASSERT_GE(failCanvas.GetSurfaceQueryCount(), 2);
    EXPECT_EQ(ReadSurfacePixelAt(failSurface, canvasWidth, canvasHeight, 50, 50), expectedLine);
    EXPECT_EQ(ReadSurfacePixelAt(failSurface, canvasWidth, canvasHeight, 60, 50), expectedBody);
    EXPECT_EQ(ReadSurfacePixelAt(failSurface, canvasWidth, canvasHeight, 110, 50), expectedOutside);

    auto controlSurface = makeStripeSurface();
    ASSERT_NE(controlSurface, nullptr);
    DrawCoverageNGFilterOnSurface(controlSurface, validFilter);
    EXPECT_EQ(ReadSurfacePixelAt(controlSurface, canvasWidth, canvasHeight, 50, 50), expectedLine);
    EXPECT_EQ(ReadSurfacePixelAt(controlSurface, canvasWidth, canvasHeight, 60, 50), expectedBody);
    EXPECT_EQ(ReadSurfacePixelAt(controlSurface, canvasWidth, canvasHeight, 110, 50), expectedBody);
}

namespace {
// 4x5 identity color matrix in Drawing::ColorMatrix layout (row 3 = alpha row at indices 15-19).
const std::vector<float> COLOR_MATRIX_IDENTITY = {
    1.f, 0.f, 0.f, 0.f, 0.f,
    0.f, 1.f, 0.f, 0.f, 0.f,
    0.f, 0.f, 1.f, 0.f, 0.f,
    0.f, 0.f, 0.f, 1.f, 0.f,
};
 
std::shared_ptr<RSNGRenderColorMatrixFilter> MakeColorMatrixNGFilter()
{
    return std::static_pointer_cast<RSNGRenderColorMatrixFilter>(
        RSNGRenderFilterBase::Create(RSNGEffectType::COLOR_MATRIX_FILTER));
}
 
void SetColorMatrixValue(const std::shared_ptr<RSNGRenderColorMatrixFilter>& ngFilter,
    const std::vector<float>& matrix)
{
    ngFilter->Setter<ColorMatrixMatrixRenderTag>(matrix);
}
 
// Builds a coverage-filter drawable whose coverage slot carries the given NG filter, then syncs it.
std::shared_ptr<DrawableV2::RSCoverageFilterDrawable> MakeCoverageDrawable(
    const std::shared_ptr<RSRenderNode>& node, const std::shared_ptr<RSNGRenderFilterBase>& ngFilter)
{
    auto& properties = node->GetMutableRenderProperties();
    properties.SetCoverageNGFilter(ngFilter);
    properties.GetEffectProperties().GenerateCoverageFilter();
    auto drawable = std::static_pointer_cast<DrawableV2::RSCoverageFilterDrawable>(
        DrawableV2::RSCoverageFilterDrawable::OnGenerate(*node));
    if (drawable != nullptr) {
        drawable->OnSync();
    }
    return drawable;
}
 
// Wraps a ColorMatrix NG filter in a drawing filter (the form carried by the coverage slot).
std::shared_ptr<RSDrawingFilter> MakeColorMatrixDrawingFilter(
    const std::shared_ptr<RSNGRenderColorMatrixFilter>& ngFilter)
{
    auto drawingFilter = std::make_shared<RSDrawingFilter>();
    drawingFilter->SetNGRenderFilter(ngFilter);
    return drawingFilter;
}
 
void ExpectMatrixEquals(const std::vector<float>& actual, const std::vector<float>& expected)
{
    ASSERT_EQ(actual.size(), expected.size());
    for (size_t i = 0; i < expected.size(); i++) {
        EXPECT_FLOAT_EQ(actual[i], expected[i]) << "index " << i;
    }
}
} // namespace

/**
 * @tc.name: CoverageColorMatrixOnGenerateAndSyncSyncsRenderState
 * @tc.desc: OnGenerate/OnUpdate/OnSync with a COLOR_MATRIX coverage filter moves the staged drawing
 *           filter into the render-side slot and clears the pending-sync flag.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageColorMatrixOnGenerateAndSyncSyncsRenderState, TestSize.Level1)
{
    auto node = std::make_shared<RSRenderNode>(1);
    ASSERT_NE(node, nullptr);
    node->GetMutableRenderProperties().SetBounds(Vector4f(0.f, 0.f, 100.f, 50.f));
    auto ngFilter = MakeColorMatrixNGFilter();
    SetColorMatrixValue(ngFilter, COLOR_MATRIX_IDENTITY);
    auto drawable = MakeCoverageDrawable(node, ngFilter);
    ASSERT_NE(drawable, nullptr);
    // OnSync moved the staged color-matrix drawing filter into the render-side slot.
    ASSERT_NE(drawable->renderFilter_, nullptr);
    ASSERT_TRUE(drawable->renderFilter_->IsDrawingFilter());
    auto drawingFilter = std::static_pointer_cast<RSDrawingFilter>(drawable->renderFilter_);
    EXPECT_EQ(drawingFilter->GetNGRenderFilter(), ngFilter);
    // OnSync consumed the staged filter: no pending sync remains and the staging slot is empty.
    EXPECT_FALSE(drawable->needSync_);
    EXPECT_EQ(drawable->stagingFilter_, nullptr);
    EXPECT_FALSE(drawable->skipDraw_);
}

/**
 * @tc.name: CoverageColorMatrixOnSyncWithoutNewFilterKeepsRenderFilter
 * @tc.desc: OnSync without a newly staged filter (needSync_ false) keeps the render-side filter,
 *           so static frames keep the effect.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageColorMatrixOnSyncWithoutNewFilterKeepsRenderFilter, TestSize.Level1)
{
    auto node = std::make_shared<RSRenderNode>(1);
    ASSERT_NE(node, nullptr);
    auto ngFilter = MakeColorMatrixNGFilter();
    SetColorMatrixValue(ngFilter, COLOR_MATRIX_IDENTITY);
    auto drawable = MakeCoverageDrawable(node, ngFilter);
    ASSERT_NE(drawable, nullptr);
    ASSERT_NE(drawable->renderFilter_, nullptr);
    EXPECT_FALSE(drawable->needSync_);
    auto keptFilter = drawable->renderFilter_;
    drawable->OnSync();
    EXPECT_EQ(drawable->renderFilter_, keptFilter);
}

/**
 * @tc.name: CoverageColorMatrixOnSyncNonColorMatrixReplacesRenderFilter
 * @tc.desc: Re-syncing with a staged non-color-matrix coverage filter swaps the render-side filter to
 *           the newly staged drawing filter.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageColorMatrixOnSyncNonColorMatrixReplacesRenderFilter, TestSize.Level1)
{
    auto node = std::make_shared<RSRenderNode>(1);
    ASSERT_NE(node, nullptr);
    auto ngFilter = MakeColorMatrixNGFilter();
    SetColorMatrixValue(ngFilter, COLOR_MATRIX_IDENTITY);
    auto drawable = MakeCoverageDrawable(node, ngFilter);
    ASSERT_NE(drawable, nullptr);
    ASSERT_NE(drawable->renderFilter_, nullptr);

    // Stage a blur coverage filter on the same drawable: OnUpdate stages, OnSync swaps it in.
    auto& properties = node->GetMutableRenderProperties();
    auto blurFilter = RSNGRenderFilterBase::Create(RSNGEffectType::BLUR);
    properties.SetCoverageNGFilter(blurFilter);
    properties.GetEffectProperties().GenerateCoverageFilter();
    ASSERT_TRUE(drawable->OnUpdate(*node));
    drawable->OnSync();
    ASSERT_NE(drawable->renderFilter_, nullptr);
    ASSERT_TRUE(drawable->renderFilter_->IsDrawingFilter());
    auto drawingFilter = std::static_pointer_cast<RSDrawingFilter>(drawable->renderFilter_);
    EXPECT_EQ(drawingFilter->GetNGRenderFilter(), blurFilter);
}

/**
 * @tc.name: CoverageColorMatrixOnSyncWithFusedSkip
 * @tc.desc: Fused skip consumes the staged filter on sync: stagingFilter_ is cleared, skipDraw_
 *           propagates to the render thread and no render-side filter is installed.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageColorMatrixOnSyncWithFusedSkip, TestSize.Level1)
{
    auto node = std::make_shared<RSRenderNode>(1);
    ASSERT_NE(node, nullptr);
    auto& properties = node->GetMutableRenderProperties();
    auto ngFilter = MakeColorMatrixNGFilter();
    SetColorMatrixValue(ngFilter, COLOR_MATRIX_IDENTITY);
    properties.SetCoverageNGFilter(ngFilter);
    properties.GetEffectProperties().GenerateCoverageFilter();
    auto drawable = std::make_shared<DrawableV2::RSCoverageFilterDrawable>();
    ASSERT_TRUE(drawable->OnUpdate(*node));
    drawable->SetFusedSkip(true);
    drawable->OnSync();
    EXPECT_EQ(drawable->stagingFilter_, nullptr);
    EXPECT_TRUE(drawable->skipDraw_);
    EXPECT_EQ(drawable->renderFilter_, nullptr);
}

/**
 * @tc.name: CoverageColorMatrixDrawFilterSelectionBranches
 * @tc.desc: DrawFilter with a null filter, a drawing filter without an NG filter, a drawing filter
 *           carrying a non-color-matrix NG filter and a drawing filter carrying a valid COLOR_MATRIX
 *           NG filter all route through the generic pipeline without crashing; the pristine matrix
 *           tag is never mutated by the draw.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageColorMatrixDrawFilterSelectionBranches, TestSize.Level1)
{
    if (!RSSystemProperties::GetBlurEnabled()) {
        GTEST_SKIP() << "blur disabled at runtime";
    }
    auto surface = Drawing::Surface::MakeRasterN32Premul(200, 200);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas paintCanvas(surface.get());
    paintCanvas.SetDisableFilterCache(true);
    std::unique_ptr<RSFilterCacheManager> cacheManager = nullptr;
    NodeId nodeId = 1;

    // 1. null filter
    DrawableV2::RSEffectDrawableUtils::DrawFilter(&paintCanvas, nullptr, cacheManager, nodeId, false);
    // 2. drawing filter without an NG render filter
    auto emptyDrawing = std::make_shared<RSDrawingFilter>();
    DrawableV2::RSEffectDrawableUtils::DrawFilter(&paintCanvas, emptyDrawing, cacheManager, nodeId, false);
    // 3. drawing filter with a non-color-matrix NG filter
    auto blurDrawing = std::make_shared<RSDrawingFilter>();
    blurDrawing->SetNGRenderFilter(RSNGRenderFilterBase::Create(RSNGEffectType::BLUR));
    DrawableV2::RSEffectDrawableUtils::DrawFilter(&paintCanvas, blurDrawing, cacheManager, nodeId, false);
    // 4. drawing filter with a valid COLOR_MATRIX NG filter (generic pipeline)
    auto ngFilter = MakeColorMatrixNGFilter();
    SetColorMatrixValue(ngFilter, COLOR_MATRIX_IDENTITY);
    auto ceDrawing = MakeColorMatrixDrawingFilter(ngFilter);
    DrawableV2::RSEffectDrawableUtils::DrawFilter(&paintCanvas, ceDrawing, cacheManager, nodeId, false);
    // The pristine matrix tag is never mutated by the draw.
    ExpectMatrixEquals(ngFilter->Getter<ColorMatrixMatrixRenderTag>()->Get(), COLOR_MATRIX_IDENTITY);
}

/**
 * @tc.name: CoverageColorMatrixOnFilterUpdated
 * @tc.desc: OnFilterUpdated resets stagingSkipDraw_ and injects the SDF shape (rrect fallback or the
 *           resolved shape) into a drawing ColorMatrix filter; a non-drawing filter only resets the skip.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageColorMatrixOnFilterUpdated, TestSize.Level1)
{
    RSRenderNode node(1);
    node.GetMutableRenderProperties().SetBounds(Vector4f(0.f, 0.f, 100.f, 50.f));
    auto drawable = std::make_shared<DrawableV2::RSCoverageFilterDrawable>();
    drawable->stagingSkipDraw_ = true;

    // Non-drawing filter: skip reset happens, no shape injection into a non-drawing filter.
    auto plainFilter = std::make_shared<RSFilter>();
    drawable->OnFilterUpdated(node, plainFilter);
    EXPECT_FALSE(drawable->stagingSkipDraw_);

    // Drawing ColorMatrix filter: the rrect fallback shape is injected into the NG filter.
    auto ceFilter = MakeColorMatrixNGFilter();
    auto drawingFilter = MakeColorMatrixDrawingFilter(ceFilter);
    drawable->stagingSkipDraw_ = true;
    drawable->OnFilterUpdated(node, drawingFilter);
    EXPECT_FALSE(drawable->stagingSkipDraw_);
    auto injected = ceFilter->Getter<ColorMatrixShapeRenderTag>()->Get();
    ASSERT_NE(injected, nullptr);
    EXPECT_EQ(injected->GetType(), RSNGEffectType::SDF_RRECT_SHAPE);

    // Drawing ColorMatrix filter with a resolved SDF shape on the properties: that shape is injected.
    auto sdfShape = RSNGRenderShapeBase::Create(RSNGEffectType::SDF_RRECT_SHAPE);
    node.GetMutableRenderProperties().SetSDFShape(sdfShape);
    drawable->OnFilterUpdated(node, drawingFilter);
    EXPECT_EQ(ceFilter->Getter<ColorMatrixShapeRenderTag>()->Get(),
        RSPropertyDrawableUtils::GetResolvedSDFShape(node.GetRenderProperties()));
    node.GetMutableRenderProperties().SetSDFShape(nullptr);
}

/**
 * @tc.name: CoverageColorMatrixOnDrawGenericRoute
 * @tc.desc: OnDraw with a non-color-matrix coverage filter routes through the base RenderFilter
 *           (generic path) and does not crash on a headless canvas.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageColorMatrixOnDrawGenericRoute, TestSize.Level1)
{
    if (!RSSystemProperties::GetBlurEnabled()) {
        GTEST_SKIP() << "blur disabled at runtime";
    }
    DrawableV2::RSCoverageFilterDrawable drawable;
    auto blurDrawing = std::make_shared<RSDrawingFilter>();
    blurDrawing->SetNGRenderFilter(RSNGRenderFilterBase::Create(RSNGEffectType::BLUR));
    drawable.renderFilter_ = blurDrawing;
    auto surface = Drawing::Surface::MakeRasterN32Premul(200, 200);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas paintCanvas(surface.get());
    paintCanvas.SetDisableFilterCache(true);
    Drawing::Rect rect(0.f, 0.f, 100.f, 60.f);
    drawable.OnDraw(&paintCanvas, &rect); // generic path, must not crash
    EXPECT_NE(drawable.renderFilter_, nullptr);
}

/**
 * @tc.name: CoverageColorMatrixDrawFilterRepeatedDrawsDoNotCompound
 * @tc.desc: A COLOR_MATRIX filter draws through the generic pipeline: DrawFilter never folds the
 *           canvas alpha into the matrix and never modifies the matrix tag, so repeated draws with
 *           a 0.5 canvas alpha never compound; the canvas alpha is carried by the brushAlpha path
 *           in RSDrawingFilter::DrawImageRect and stays unchanged across the draw.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageColorMatrixDrawFilterRepeatedDrawsDoNotCompound, TestSize.Level1)
{
    if (!RSSystemProperties::GetBlurEnabled()) {
        GTEST_SKIP() << "blur disabled at runtime";
    }
    auto ngFilter = MakeColorMatrixNGFilter();
    SetColorMatrixValue(ngFilter, COLOR_MATRIX_IDENTITY);
    auto drawingFilter = MakeColorMatrixDrawingFilter(ngFilter);

    auto surface = Drawing::Surface::MakeRasterN32Premul(200, 200);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas paintCanvas(surface.get());
    paintCanvas.SetDisableFilterCache(true);
    paintCanvas.SetAlpha(0.5f);
    EXPECT_FLOAT_EQ(paintCanvas.GetAlpha(), 0.5f);
    std::unique_ptr<RSFilterCacheManager> cacheManager = nullptr;

    DrawableV2::RSEffectDrawableUtils::DrawFilter(&paintCanvas, drawingFilter, cacheManager, 1, false);
    // The pristine tag is untouched after the first draw.
    ExpectMatrixEquals(ngFilter->Getter<ColorMatrixMatrixRenderTag>()->Get(), COLOR_MATRIX_IDENTITY);
    // A second draw reuses the same pristine tag: nothing accumulates across draws.
    DrawableV2::RSEffectDrawableUtils::DrawFilter(&paintCanvas, drawingFilter, cacheManager, 1, false);
    ExpectMatrixEquals(ngFilter->Getter<ColorMatrixMatrixRenderTag>()->Get(), COLOR_MATRIX_IDENTITY);
    // Non-foreground (colorMatrix) draw: the canvas alpha is never reset nor folded.
    EXPECT_FLOAT_EQ(paintCanvas.GetAlpha(), 0.5f);
}

/**
 * @tc.name: CoverageColorMatrixDrawFilterEmptyMatrixDrawsGeneric
 * @tc.desc: A COLOR_MATRIX filter without a 20-float matrix routes through the generic pipeline like
 *           any other filter; the pristine matrix tag stays empty, the canvas alpha is untouched and
 *           drawing does not crash.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageColorMatrixDrawFilterEmptyMatrixDrawsGeneric, TestSize.Level1)
{
    if (!RSSystemProperties::GetBlurEnabled()) {
        GTEST_SKIP() << "blur disabled at runtime";
    }
    auto ngFilter = MakeColorMatrixNGFilter(); // matrix tag unset -> empty vector
    ASSERT_TRUE(ngFilter->Getter<ColorMatrixMatrixRenderTag>()->Get().empty());
    auto drawingFilter = MakeColorMatrixDrawingFilter(ngFilter);

    auto surface = Drawing::Surface::MakeRasterN32Premul(200, 200);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas paintCanvas(surface.get());
    paintCanvas.SetDisableFilterCache(true);
    paintCanvas.SetAlpha(0.5f);
    std::unique_ptr<RSFilterCacheManager> cacheManager = nullptr;

    // Empty matrix: still the generic path, the pristine tag is never rewritten.
    DrawableV2::RSEffectDrawableUtils::DrawFilter(&paintCanvas, drawingFilter, cacheManager, 1, false);
    EXPECT_TRUE(ngFilter->Getter<ColorMatrixMatrixRenderTag>()->Get().empty());
    EXPECT_FLOAT_EQ(paintCanvas.GetAlpha(), 0.5f);
}

/**
 * @tc.name: CoverageColorMatrixDrawFilterKeepsCanvasAlpha
 * @tc.desc: A COLOR_MATRIX filter is not a foreground filter, so DrawFilter takes the kNone
 *           save/restore branch: the canvas alpha is neither folded into the matrix nor reset to
 *           1.0 — it stays exactly as set before the draw (the alpha is naturally carried to the
 *           RSDrawingFilter::DrawImageRect brushAlpha path at paste time). The pristine matrix tag
 *           is never polluted, and a filter whose GE container was never OnSync-built also draws
 *           through the same path without crashing.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageColorMatrixDrawFilterKeepsCanvasAlpha, TestSize.Level1)
{
    if (!RSSystemProperties::GetBlurEnabled()) {
        GTEST_SKIP() << "blur disabled at runtime";
    }
    auto surface = Drawing::Surface::MakeRasterN32Premul(200, 200);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas paintCanvas(surface.get());
    paintCanvas.SetDisableFilterCache(true);
    std::unique_ptr<RSFilterCacheManager> cacheManager = nullptr; // raster -> imageSnapshot branch
    NodeId nodeId = 1;

    // (a) No OnSync -> GE container not built yet: the generic pipeline still draws without crashing.
    auto noSyncNgFilter = MakeColorMatrixNGFilter();
    SetColorMatrixValue(noSyncNgFilter, COLOR_MATRIX_IDENTITY);
    auto noSyncDrawing = MakeColorMatrixDrawingFilter(noSyncNgFilter);
    ASSERT_EQ(noSyncDrawing->GetGEContainer(), nullptr);
    DrawableV2::RSEffectDrawableUtils::DrawFilter(&paintCanvas, noSyncDrawing, cacheManager, nodeId, false);
    ExpectMatrixEquals(noSyncNgFilter->Getter<ColorMatrixMatrixRenderTag>()->Get(),
        COLOR_MATRIX_IDENTITY);

    // (b) OnSync-built GE container: the canvas alpha is preserved verbatim (no fold, no reset).
    auto ngFilter = MakeColorMatrixNGFilter();
    SetColorMatrixValue(ngFilter, COLOR_MATRIX_IDENTITY);
    auto drawingFilter = MakeColorMatrixDrawingFilter(ngFilter);
    drawingFilter->OnSync();
    ASSERT_NE(drawingFilter->GetGEContainer(), nullptr);
    paintCanvas.SetAlpha(0.5f);
    ASSERT_FLOAT_EQ(paintCanvas.GetAlpha(), 0.5f);
    DrawableV2::RSEffectDrawableUtils::DrawFilter(&paintCanvas, drawingFilter, cacheManager, nodeId, false);
    EXPECT_FLOAT_EQ(paintCanvas.GetAlpha(), 0.5f);
    // The pristine matrix tag is not polluted by the draw.
    ExpectMatrixEquals(ngFilter->Getter<ColorMatrixMatrixRenderTag>()->Get(), COLOR_MATRIX_IDENTITY);

    // (c) Alpha 1.0 draw: equally untouched, tag still pristine.
    paintCanvas.SetAlpha(1.0f);
    DrawableV2::RSEffectDrawableUtils::DrawFilter(&paintCanvas, drawingFilter, cacheManager, nodeId, false);
    EXPECT_FLOAT_EQ(paintCanvas.GetAlpha(), 1.0f);
    ExpectMatrixEquals(ngFilter->Getter<ColorMatrixMatrixRenderTag>()->Get(), COLOR_MATRIX_IDENTITY);
}

/**
 * @tc.name: CoverageColorMatrixDrawFilterGenericRouteAlphaBalanced
 * @tc.desc: With a null cache manager the raster surface drives the image-snapshot branch. A
 *           COLOR_MATRIX filter routes through the generic pipeline without crashing; because it
 *           is not a foreground filter, DrawFilter takes the kNone branch and never modifies the
 *           canvas alpha (the alpha stays exactly as set before/after the draw) and the pristine
 *           matrix tag is never polluted; a non-color-matrix filter also routes through the
 *           generic pipeline without crashing.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageColorMatrixDrawFilterGenericRouteAlphaBalanced, TestSize.Level1)
{
    if (!RSSystemProperties::GetBlurEnabled()) {
        GTEST_SKIP() << "blur disabled at runtime";
    }
    auto surface = Drawing::Surface::MakeRasterN32Premul(200, 200);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas paintCanvas(surface.get());
    paintCanvas.SetDisableFilterCache(true);
    std::unique_ptr<RSFilterCacheManager> cacheManager = nullptr; // raster -> imageSnapshot branch
    NodeId nodeId = 1;

    // COLOR_MATRIX filter: generic pipeline; kNone save/restore branch keeps the canvas alpha intact.
    auto ngFilter = MakeColorMatrixNGFilter();
    SetColorMatrixValue(ngFilter, COLOR_MATRIX_IDENTITY);
    auto ceDrawing = MakeColorMatrixDrawingFilter(ngFilter);
    paintCanvas.SetAlpha(0.5f);
    ASSERT_FLOAT_EQ(paintCanvas.GetAlpha(), 0.5f);
    DrawableV2::RSEffectDrawableUtils::DrawFilter(&paintCanvas, ceDrawing, cacheManager, nodeId, false);
    // Non-foreground draw: the canvas alpha is never modified in the first place.
    EXPECT_FLOAT_EQ(paintCanvas.GetAlpha(), 0.5f);
    ExpectMatrixEquals(ngFilter->Getter<ColorMatrixMatrixRenderTag>()->Get(), COLOR_MATRIX_IDENTITY);

    // A second draw at alpha 1.0 also leaves the alpha balanced and the tag untouched.
    paintCanvas.SetAlpha(1.0f);
    DrawableV2::RSEffectDrawableUtils::DrawFilter(&paintCanvas, ceDrawing, cacheManager, nodeId, false);
    EXPECT_FLOAT_EQ(paintCanvas.GetAlpha(), 1.0f);
    ExpectMatrixEquals(ngFilter->Getter<ColorMatrixMatrixRenderTag>()->Get(), COLOR_MATRIX_IDENTITY);

    // Non-color-matrix filter: also generic pipeline, no crash, alpha preserved.
    auto blurDrawing = std::make_shared<RSDrawingFilter>();
    blurDrawing->SetNGRenderFilter(RSNGRenderFilterBase::Create(RSNGEffectType::BLUR));
    paintCanvas.SetAlpha(0.5f);
    DrawableV2::RSEffectDrawableUtils::DrawFilter(&paintCanvas, blurDrawing, cacheManager, nodeId, false);
    EXPECT_FLOAT_EQ(paintCanvas.GetAlpha(), 0.5f);
}

/**
 * @tc.name: CoverageColorMatrixDrawFilterGuardAndSDFShape
 * @tc.desc: DrawFilter bails out safely on a null canvas / null filter; a COLOR_MATRIX filter that
 *           carries an SDF shape still routes through the generic pipeline without crashing and
 *           leaves the pristine matrix tag untouched.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageColorMatrixDrawFilterGuardAndSDFShape, TestSize.Level1)
{
    if (!RSSystemProperties::GetBlurEnabled()) {
        GTEST_SKIP() << "blur disabled at runtime";
    }
    auto ngFilter = MakeColorMatrixNGFilter();
    SetColorMatrixValue(ngFilter, COLOR_MATRIX_IDENTITY);
    auto drawingFilter = MakeColorMatrixDrawingFilter(ngFilter);
    std::unique_ptr<RSFilterCacheManager> cacheManager = nullptr;

    // null canvas guard
    DrawableV2::RSEffectDrawableUtils::DrawFilter(nullptr, drawingFilter, cacheManager, 1, false);

    auto surface = Drawing::Surface::MakeRasterN32Premul(200, 200);
    ASSERT_NE(surface, nullptr);
    RSPaintFilterCanvas paintCanvas(surface.get());
    paintCanvas.SetDisableFilterCache(true);

    // null filter guard
    DrawableV2::RSEffectDrawableUtils::DrawFilter(&paintCanvas, nullptr, cacheManager, 1, false);

    // SDF shape carried by the NG filter: generic pipeline, no crash, pristine tag untouched.
    ngFilter->Setter<ColorMatrixShapeRenderTag>(RSNGRenderShapeBase::Create(RSNGEffectType::SDF_RRECT_SHAPE));
    DrawableV2::RSEffectDrawableUtils::DrawFilter(&paintCanvas, drawingFilter, cacheManager, 1, false);
    ExpectMatrixEquals(ngFilter->Getter<ColorMatrixMatrixRenderTag>()->Get(), COLOR_MATRIX_IDENTITY);
}

/**
 * @tc.name: CoverageColorMatrixOnFilterUpdatedNullFilter
 * @tc.desc: OnFilterUpdated with a null filter takes the short-circuit false side of the
 *           "filter && IsDrawingFilter()" branch: the staging skip flag is still reset and
 *           nothing is injected; a subsequent update with a drawing ColorMatrix filter still
 *           injects the SDF shape normally.
 * @tc.type: FUNC
 */
HWTEST_F(RSFilterDrawableTest, CoverageColorMatrixOnFilterUpdatedNullFilter, TestSize.Level1)
{
    RSRenderNode node(1);
    node.GetMutableRenderProperties().SetBounds(Vector4f(0.f, 0.f, 100.f, 50.f));
    auto drawable = std::make_shared<DrawableV2::RSCoverageFilterDrawable>();

    // Null filter: only the skip reset happens, no crash, no shape injection.
    drawable->stagingSkipDraw_ = true;
    drawable->OnFilterUpdated(node, nullptr);
    EXPECT_FALSE(drawable->stagingSkipDraw_);

    // A follow-up update with a drawing ColorMatrix filter still injects the fallback SDF shape.
    auto ceFilter = MakeColorMatrixNGFilter();
    auto drawingFilter = MakeColorMatrixDrawingFilter(ceFilter);
    drawable->OnFilterUpdated(node, drawingFilter);
    EXPECT_FALSE(drawable->stagingSkipDraw_);
    auto injected = ceFilter->Getter<ColorMatrixShapeRenderTag>()->Get();
    ASSERT_NE(injected, nullptr);
    EXPECT_EQ(injected->GetType(), RSNGEffectType::SDF_RRECT_SHAPE);
}

} // namespace OHOS::Rosen
