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

#ifdef USE_PRIMITIVE
#include "gtest/gtest.h"
#include "drawable/rs_drawable.h"
#include "drawable/rs_render_node_drawable_adapter.h"
#include "drawable/rs_render_node_drawable.h"
#include "draw/prim_list.h"
#include "params/rs_render_params.h"
#include "pipeline/rs_paint_filter_canvas.h"
#include "pipeline/rs_render_node.h"
#include "primitive/primitive_adapter.h"

using namespace testing;
using namespace testing::ext;
using namespace OHOS::Rosen;
using namespace OHOS::Rosen::DrawableV2;

namespace OHOS::Rosen {
class RSRenderNodeDrawableAdapterPrimitiveTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

void RSRenderNodeDrawableAdapterPrimitiveTest::SetUpTestCase() {}
void RSRenderNodeDrawableAdapterPrimitiveTest::TearDownTestCase() {}
void RSRenderNodeDrawableAdapterPrimitiveTest::SetUp() {}
void RSRenderNodeDrawableAdapterPrimitiveTest::TearDown() {}

class ConcreteRSRenderNodeDrawableAdapter : public DrawableV2::RSRenderNodeDrawableAdapter {
public:
    explicit ConcreteRSRenderNodeDrawableAdapter(std::shared_ptr<const RSRenderNode> node)
        : RSRenderNodeDrawableAdapter(std::move(node))
    {}
    void Draw(Drawing::Canvas& canvas) {}
};

class TestDrawableForOnDrawPrimitive : public RSDrawable {
public:
    TestDrawableForOnDrawPrimitive(bool usePrimList) : usePrimList_(usePrimList) {}
    ~TestDrawableForOnDrawPrimitive() override = default;

    void OnDraw(Drawing::Canvas* canvas, const Drawing::Rect* rect) const override {}
    void OnSync() override {}

    bool UsePrimList() const override
    {
        return usePrimList_;
    }

private:
    bool usePrimList_;
};

HWTEST_F(RSRenderNodeDrawableAdapterPrimitiveTest, GetSelfPrimDirtyBitmapTest, TestSize.Level1)
{
    NodeId id = 0;
    auto node = std::make_shared<RSRenderNode>(id);
    auto adapter = std::make_shared<ConcreteRSRenderNodeDrawableAdapter>(node);
    auto selfBitmap = adapter->GetSelfPrimDirtyBitmap();
    ASSERT_NE(selfBitmap, nullptr);
    EXPECT_TRUE(selfBitmap->none());
}

HWTEST_F(RSRenderNodeDrawableAdapterPrimitiveTest, GetInfectiousPrimDirtyBitmapTest, TestSize.Level1)
{
    NodeId id = 0;
    auto node = std::make_shared<RSRenderNode>(id);
    auto adapter = std::make_shared<ConcreteRSRenderNodeDrawableAdapter>(node);
    auto infectiousBitmap = adapter->GetInfectiousPrimDirtyBitmap();
    ASSERT_NE(infectiousBitmap, nullptr);
    EXPECT_TRUE(infectiousBitmap->none());
}

HWTEST_F(RSRenderNodeDrawableAdapterPrimitiveTest, MergeInfectiousDirtyTypesWithNullptr, TestSize.Level1)
{
    NodeId id = 0;
    auto node = std::make_shared<RSRenderNode>(id);
    auto adapter = std::make_shared<ConcreteRSRenderNodeDrawableAdapter>(node);
    auto selfBitmap = adapter->GetSelfPrimDirtyBitmap();
    auto infectiousBitmap = adapter->GetInfectiousPrimDirtyBitmap();
    selfBitmap->set(static_cast<size_t>(PrimitiveDirtyType::REBUILD));
    infectiousBitmap->set(static_cast<size_t>(PrimitiveDirtyType::DIRTY));
    adapter->MergeInfectiousDirtyTypes(nullptr);
    EXPECT_TRUE(selfBitmap->test(static_cast<size_t>(PrimitiveDirtyType::REBUILD)));
    EXPECT_TRUE(infectiousBitmap->test(static_cast<size_t>(PrimitiveDirtyType::DIRTY)));
}

HWTEST_F(RSRenderNodeDrawableAdapterPrimitiveTest, MergeInfectiousDirtyTypesWithValidBitmap, TestSize.Level1)
{
    NodeId id = 0;
    auto node = std::make_shared<RSRenderNode>(id);
    auto adapter = std::make_shared<ConcreteRSRenderNodeDrawableAdapter>(node);
    auto selfBitmap = adapter->GetSelfPrimDirtyBitmap();
    auto infectiousBitmap = adapter->GetInfectiousPrimDirtyBitmap();
    selfBitmap->set(static_cast<size_t>(PrimitiveDirtyType::REBUILD));
    infectiousBitmap->set(static_cast<size_t>(PrimitiveDirtyType::DIRTY));
    PrimitiveDirtyBitmap mergeBitmap;
    mergeBitmap.set(static_cast<size_t>(PrimitiveDirtyType::MATRIX));
    mergeBitmap.set(static_cast<size_t>(PrimitiveDirtyType::CLIP));
    adapter->MergeInfectiousDirtyTypes(&mergeBitmap);
    EXPECT_TRUE(selfBitmap->test(static_cast<size_t>(PrimitiveDirtyType::REBUILD)));
    EXPECT_TRUE(selfBitmap->test(static_cast<size_t>(PrimitiveDirtyType::MATRIX)));
    EXPECT_TRUE(selfBitmap->test(static_cast<size_t>(PrimitiveDirtyType::CLIP)));
    EXPECT_TRUE(infectiousBitmap->test(static_cast<size_t>(PrimitiveDirtyType::DIRTY)));
    EXPECT_TRUE(infectiousBitmap->test(static_cast<size_t>(PrimitiveDirtyType::MATRIX)));
    EXPECT_TRUE(infectiousBitmap->test(static_cast<size_t>(PrimitiveDirtyType::CLIP)));
}

HWTEST_F(RSRenderNodeDrawableAdapterPrimitiveTest, MergeInfectiousDirtyTypesAllTypes, TestSize.Level1)
{
    NodeId id = 0;
    auto node = std::make_shared<RSRenderNode>(id);
    auto adapter = std::make_shared<ConcreteRSRenderNodeDrawableAdapter>(node);
    auto selfBitmap = adapter->GetSelfPrimDirtyBitmap();
    auto infectiousBitmap = adapter->GetInfectiousPrimDirtyBitmap();
    PrimitiveDirtyBitmap mergeBitmap;
    for (int i = 0; i < static_cast<int>(PrimitiveDirtyType::MAX); i++) {
        mergeBitmap.set(i);
    }
    adapter->MergeInfectiousDirtyTypes(&mergeBitmap);
    for (int i = 0; i < static_cast<int>(PrimitiveDirtyType::MAX); i++) {
        EXPECT_TRUE(selfBitmap->test(i));
        EXPECT_TRUE(infectiousBitmap->test(i));
    }
}

HWTEST_F(RSRenderNodeDrawableAdapterPrimitiveTest, ResetDirtyTypesTest, TestSize.Level1)
{
    NodeId id = 0;
    auto node = std::make_shared<RSRenderNode>(id);
    auto adapter = std::make_shared<ConcreteRSRenderNodeDrawableAdapter>(node);
    auto selfBitmap = adapter->GetSelfPrimDirtyBitmap();
    auto infectiousBitmap = adapter->GetInfectiousPrimDirtyBitmap();
    selfBitmap->set(static_cast<size_t>(PrimitiveDirtyType::REBUILD));
    selfBitmap->set(static_cast<size_t>(PrimitiveDirtyType::MATRIX));
    infectiousBitmap->set(static_cast<size_t>(PrimitiveDirtyType::DIRTY));
    infectiousBitmap->set(static_cast<size_t>(PrimitiveDirtyType::CLIP));
    adapter->ResetDirtyTypes();
    EXPECT_TRUE(selfBitmap->none());
    EXPECT_TRUE(infectiousBitmap->none());
}

HWTEST_F(RSRenderNodeDrawableAdapterPrimitiveTest, PrimitiveDirtyBitmapMultipleMerge, TestSize.Level1)
{
    NodeId id = 0;
    auto node = std::make_shared<RSRenderNode>(id);
    auto adapter = std::make_shared<ConcreteRSRenderNodeDrawableAdapter>(node);
    auto selfBitmap = adapter->GetSelfPrimDirtyBitmap();
    auto infectiousBitmap = adapter->GetInfectiousPrimDirtyBitmap();
    PrimitiveDirtyBitmap mergeBitmap1;
    mergeBitmap1.set(static_cast<size_t>(PrimitiveDirtyType::REBUILD));
    adapter->MergeInfectiousDirtyTypes(&mergeBitmap1);
    PrimitiveDirtyBitmap mergeBitmap2;
    mergeBitmap2.set(static_cast<size_t>(PrimitiveDirtyType::MATRIX));
    adapter->MergeInfectiousDirtyTypes(&mergeBitmap2);
    EXPECT_TRUE(selfBitmap->test(static_cast<size_t>(PrimitiveDirtyType::REBUILD)));
    EXPECT_TRUE(selfBitmap->test(static_cast<size_t>(PrimitiveDirtyType::MATRIX)));
    EXPECT_TRUE(infectiousBitmap->test(static_cast<size_t>(PrimitiveDirtyType::REBUILD)));
    EXPECT_TRUE(infectiousBitmap->test(static_cast<size_t>(PrimitiveDirtyType::MATRIX)));
}

HWTEST_F(RSRenderNodeDrawableAdapterPrimitiveTest, GetSelfPrimDirtyBitmapMultipleAdapters, TestSize.Level1)
{
    NodeId id1 = 0;
    NodeId id2 = 1;
    auto node1 = std::make_shared<RSRenderNode>(id1);
    auto node2 = std::make_shared<RSRenderNode>(id2);
    auto adapter1 = std::make_shared<ConcreteRSRenderNodeDrawableAdapter>(node1);
    auto adapter2 = std::make_shared<ConcreteRSRenderNodeDrawableAdapter>(node2);
    auto selfBitmap1 = adapter1->GetSelfPrimDirtyBitmap();
    auto selfBitmap2 = adapter2->GetSelfPrimDirtyBitmap();
    ASSERT_NE(selfBitmap1, nullptr);
    ASSERT_NE(selfBitmap2, nullptr);
    selfBitmap1->set(static_cast<size_t>(PrimitiveDirtyType::REBUILD));
    EXPECT_TRUE(selfBitmap1->test(static_cast<size_t>(PrimitiveDirtyType::REBUILD)));
    EXPECT_TRUE(selfBitmap2->none());
}

HWTEST_F(RSRenderNodeDrawableAdapterPrimitiveTest, AutoDirtyTypesRestoreSaveAndRestore, TestSize.Level1)
{
    NodeId id = 0;
    auto node = std::make_shared<RSRenderNode>(id);
    auto adapter = std::make_shared<ConcreteRSRenderNodeDrawableAdapter>(node);
    auto primAdapter = std::make_shared<PrimListAdapter>();

    PrimitiveDirtyBitmap selfBitmap;
    selfBitmap.set(static_cast<int>(PrimitiveDirtyType::DIRTY));
    PrimitiveDirtyBitmap infectiousBitmap;
    infectiousBitmap.set(static_cast<int>(PrimitiveDirtyType::CLIP));

    primAdapter->selfPrimDirtyBitmap_ = &selfBitmap;
    primAdapter->infectiousPrimDirtyBitmap_ = &infectiousBitmap;
    primAdapter->isDrawSkipped_ = false;
    primAdapter->isChildrenSkipped_ = false;

    {
        AutoDirtyTypesRestore restore(primAdapter.get(), *adapter);
        EXPECT_TRUE(primAdapter->isDrawSkipped_);
        EXPECT_TRUE(primAdapter->isChildrenSkipped_);
    }

    EXPECT_FALSE(primAdapter->isDrawSkipped_);
    EXPECT_FALSE(primAdapter->isChildrenSkipped_);
}

HWTEST_F(RSRenderNodeDrawableAdapterPrimitiveTest, AutoDirtyTypesRestoreWithNullAdapter, TestSize.Level1)
{
    NodeId id = 0;
    auto node = std::make_shared<RSRenderNode>(id);
    auto adapter = std::make_shared<ConcreteRSRenderNodeDrawableAdapter>(node);

    {
        AutoDirtyTypesRestore restore(nullptr, *adapter);
        EXPECT_TRUE(true);
    }
    EXPECT_TRUE(true);
}

HWTEST_F(RSRenderNodeDrawableAdapterPrimitiveTest, ResetDirtyTypesAfterModification, TestSize.Level1)
{
    NodeId id = 0;
    auto node = std::make_shared<RSRenderNode>(id);
    auto adapter = std::make_shared<ConcreteRSRenderNodeDrawableAdapter>(node);
    auto selfBitmap = adapter->GetSelfPrimDirtyBitmap();
    auto infectiousBitmap = adapter->GetInfectiousPrimDirtyBitmap();

    selfBitmap->set(static_cast<size_t>(PrimitiveDirtyType::REBUILD));
    selfBitmap->set(static_cast<size_t>(PrimitiveDirtyType::DIRTY));
    selfBitmap->set(static_cast<size_t>(PrimitiveDirtyType::MATRIX));
    selfBitmap->set(static_cast<size_t>(PrimitiveDirtyType::CLIP));
    selfBitmap->set(static_cast<size_t>(PrimitiveDirtyType::ALPHA));
    infectiousBitmap->set(static_cast<size_t>(PrimitiveDirtyType::DIRTY));
    infectiousBitmap->set(static_cast<size_t>(PrimitiveDirtyType::MATRIX));

    adapter->ResetDirtyTypes();

    EXPECT_TRUE(selfBitmap->none());
    EXPECT_TRUE(infectiousBitmap->none());
}

HWTEST_F(RSRenderNodeDrawableAdapterPrimitiveTest, MergeInfectiousDirtyTypesWithEmptyBitmap, TestSize.Level1)
{
    NodeId id = 0;
    auto node = std::make_shared<RSRenderNode>(id);
    auto adapter = std::make_shared<ConcreteRSRenderNodeDrawableAdapter>(node);
    auto selfBitmap = adapter->GetSelfPrimDirtyBitmap();
    auto infectiousBitmap = adapter->GetInfectiousPrimDirtyBitmap();

    selfBitmap->set(static_cast<size_t>(PrimitiveDirtyType::REBUILD));
    infectiousBitmap->set(static_cast<size_t>(PrimitiveDirtyType::DIRTY));

    PrimitiveDirtyBitmap emptyBitmap;
    adapter->MergeInfectiousDirtyTypes(&emptyBitmap);

    EXPECT_TRUE(selfBitmap->test(static_cast<size_t>(PrimitiveDirtyType::REBUILD)));
    EXPECT_TRUE(infectiousBitmap->test(static_cast<size_t>(PrimitiveDirtyType::DIRTY)));
    EXPECT_FALSE(selfBitmap->test(static_cast<size_t>(PrimitiveDirtyType::MATRIX)));
    EXPECT_FALSE(infectiousBitmap->test(static_cast<size_t>(PrimitiveDirtyType::MATRIX)));
}

HWTEST_F(RSRenderNodeDrawableAdapterPrimitiveTest, PrimDirtyBitmapOrOperation, TestSize.Level1)
{
    NodeId id = 0;
    auto node = std::make_shared<RSRenderNode>(id);
    auto adapter = std::make_shared<ConcreteRSRenderNodeDrawableAdapter>(node);
    auto selfBitmap = adapter->GetSelfPrimDirtyBitmap();
    auto infectiousBitmap = adapter->GetInfectiousPrimDirtyBitmap();

    selfBitmap->set(static_cast<size_t>(PrimitiveDirtyType::REBUILD));
    infectiousBitmap->set(static_cast<size_t>(PrimitiveDirtyType::DIRTY));

    PrimitiveDirtyBitmap otherBitmap;
    otherBitmap.set(static_cast<size_t>(PrimitiveDirtyType::MATRIX));
    otherBitmap.set(static_cast<size_t>(PrimitiveDirtyType::CLIP));

    (*selfBitmap) |= otherBitmap;
    (*infectiousBitmap) |= otherBitmap;

    EXPECT_TRUE(selfBitmap->test(static_cast<size_t>(PrimitiveDirtyType::REBUILD)));
    EXPECT_TRUE(selfBitmap->test(static_cast<size_t>(PrimitiveDirtyType::MATRIX)));
    EXPECT_TRUE(selfBitmap->test(static_cast<size_t>(PrimitiveDirtyType::CLIP)));
    EXPECT_TRUE(infectiousBitmap->test(static_cast<size_t>(PrimitiveDirtyType::DIRTY)));
    EXPECT_TRUE(infectiousBitmap->test(static_cast<size_t>(PrimitiveDirtyType::MATRIX)));
    EXPECT_TRUE(infectiousBitmap->test(static_cast<size_t>(PrimitiveDirtyType::CLIP)));
}

HWTEST_F(RSRenderNodeDrawableAdapterPrimitiveTest, PrimitiveDirtyTypeAllValues, TestSize.Level1)
{
    PrimitiveDirtyBitmap bitmap;
    bitmap.set(static_cast<size_t>(PrimitiveDirtyType::REBUILD));
    bitmap.set(static_cast<size_t>(PrimitiveDirtyType::DIRTY));
    bitmap.set(static_cast<size_t>(PrimitiveDirtyType::MATRIX));
    bitmap.set(static_cast<size_t>(PrimitiveDirtyType::CLIP));
    bitmap.set(static_cast<size_t>(PrimitiveDirtyType::ALPHA));

    EXPECT_TRUE(bitmap.test(static_cast<size_t>(PrimitiveDirtyType::REBUILD)));
    EXPECT_TRUE(bitmap.test(static_cast<size_t>(PrimitiveDirtyType::DIRTY)));
    EXPECT_TRUE(bitmap.test(static_cast<size_t>(PrimitiveDirtyType::MATRIX)));
    EXPECT_TRUE(bitmap.test(static_cast<size_t>(PrimitiveDirtyType::CLIP)));
    EXPECT_TRUE(bitmap.test(static_cast<size_t>(PrimitiveDirtyType::ALPHA)));
    EXPECT_EQ(static_cast<size_t>(PrimitiveDirtyType::MAX), 5u);
    EXPECT_EQ(bitmap.size(), 5u);
}

HWTEST_F(RSRenderNodeDrawableAdapterPrimitiveTest, OnDrawPrimitiveUsePrimListFalse, TestSize.Level1)
{
    auto drawable = std::make_shared<TestDrawableForOnDrawPrimitive>(false);
    ASSERT_NE(drawable, nullptr);

    Drawing::Canvas canvas;
    Drawing::Rect rect(0, 0, 100, 100);
    drawable->OnDrawPrimitive(&canvas, &rect);
    EXPECT_TRUE(drawable->primList_ == nullptr);
}

HWTEST_F(RSRenderNodeDrawableAdapterPrimitiveTest, OnDrawPrimitiveUsePrimListTrueWithNullAdapter, TestSize.Level1)
{
    auto drawable = std::make_shared<TestDrawableForOnDrawPrimitive>(true);
    ASSERT_NE(drawable, nullptr);

    Drawing::Canvas canvas;
    RSPaintFilterCanvas paintFilterCanvas(&canvas);
    paintFilterCanvas.primListAdapter_ = nullptr;

    Drawing::Rect rect(0, 0, 100, 100);
    drawable->OnDrawPrimitive(&paintFilterCanvas, &rect);
    EXPECT_TRUE(true);
}

HWTEST_F(RSRenderNodeDrawableAdapterPrimitiveTest, OnDrawPrimitiveWithPrimListAdapterNotEnabled, TestSize.Level1)
{
    auto drawable = std::make_shared<TestDrawableForOnDrawPrimitive>(true);
    ASSERT_NE(drawable, nullptr);

    Drawing::Canvas canvas;
    RSPaintFilterCanvas paintFilterCanvas(&canvas);
    paintFilterCanvas.primListAdapter_ = std::make_shared<PrimListAdapter>();

    Drawing::Rect rect(0, 0, 100, 100);
    drawable->OnDrawPrimitive(&paintFilterCanvas, &rect);
    EXPECT_TRUE(true);
}

HWTEST_F(RSRenderNodeDrawableAdapterPrimitiveTest, OnDrawPrimitivePrimCollectingPath, TestSize.Level1)
{
    auto drawable = std::make_shared<TestDrawableForOnDrawPrimitive>(true);
    ASSERT_NE(drawable, nullptr);

    Drawing::Canvas canvas;
    RSPaintFilterCanvas paintFilterCanvas(&canvas);
    auto primAdapter = std::make_shared<PrimListAdapter>();

    PrimitiveDirtyBitmap selfBitmap;
    primAdapter->selfPrimDirtyBitmap_ = &selfBitmap;

    primAdapter->PrimDrawResume();
    paintFilterCanvas.primListAdapter_ = primAdapter;

    drawable->isDirty_ = true;
    Drawing::Rect rect(0, 0, 100, 100);
    drawable->OnDrawPrimitive(&paintFilterCanvas, &rect);
    EXPECT_TRUE(true);
}

HWTEST_F(RSRenderNodeDrawableAdapterPrimitiveTest, DrawRangeImplTriggersOnDrawPrimitive, TestSize.Level1)
{
    NodeId id = 0;
    auto node = std::make_shared<RSRenderNode>(id);
    auto adapter = std::make_shared<ConcreteRSRenderNodeDrawableAdapter>(node);

    auto drawable = std::make_shared<TestDrawableForOnDrawPrimitive>(true);
    adapter->drawCmdList_.emplace_back(drawable);

    Drawing::Canvas canvas;
    RSPaintFilterCanvas paintFilterCanvas(&canvas);
    auto primAdapter = std::make_shared<PrimListAdapter>();
    PrimitiveDirtyBitmap selfBitmap;
    primAdapter->selfPrimDirtyBitmap_ = &selfBitmap;
    primAdapter->PrimDrawResume();
    paintFilterCanvas.primListAdapter_ = primAdapter;

    Drawing::Rect rect(0, 0, 100, 100);
    adapter->DrawRangeImpl(paintFilterCanvas, rect, 0, 1);
    EXPECT_TRUE(true);
}

HWTEST_F(RSRenderNodeDrawableAdapterPrimitiveTest, DrawRangeImplWithMultipleDrawables, TestSize.Level1)
{
    NodeId id = 0;
    auto node = std::make_shared<RSRenderNode>(id);
    auto adapter = std::make_shared<ConcreteRSRenderNodeDrawableAdapter>(node);

    auto drawable1 = std::make_shared<TestDrawableForOnDrawPrimitive>(true);
    auto drawable2 = std::make_shared<TestDrawableForOnDrawPrimitive>(false);
    auto drawable3 = std::make_shared<TestDrawableForOnDrawPrimitive>(true);
    adapter->drawCmdList_.emplace_back(drawable1);
    adapter->drawCmdList_.emplace_back(drawable2);
    adapter->drawCmdList_.emplace_back(drawable3);

    Drawing::Canvas canvas;
    RSPaintFilterCanvas paintFilterCanvas(&canvas);
    auto primAdapter = std::make_shared<PrimListAdapter>();
    PrimitiveDirtyBitmap selfBitmap;
    primAdapter->selfPrimDirtyBitmap_ = &selfBitmap;
    primAdapter->PrimDrawResume();
    paintFilterCanvas.primListAdapter_ = primAdapter;

    Drawing::Rect rect(0, 0, 100, 100);
    adapter->DrawRangeImpl(paintFilterCanvas, rect, 0, 3);
    EXPECT_TRUE(true);
}

HWTEST_F(RSRenderNodeDrawableAdapterPrimitiveTest, DrawRangeImplWithDirtyDrawable, TestSize.Level1)
{
    NodeId id = 0;
    auto node = std::make_shared<RSRenderNode>(id);
    auto adapter = std::make_shared<ConcreteRSRenderNodeDrawableAdapter>(node);

    auto drawable = std::make_shared<TestDrawableForOnDrawPrimitive>(true);
    drawable->isDirty_ = true;
    adapter->drawCmdList_.emplace_back(drawable);

    Drawing::Canvas canvas;
    RSPaintFilterCanvas paintFilterCanvas(&canvas);
    auto primAdapter = std::make_shared<PrimListAdapter>();
    primAdapter->PrimDrawResume();
    PrimitiveDirtyBitmap selfBitmap;
    primAdapter->selfPrimDirtyBitmap_ = &selfBitmap;
    paintFilterCanvas.primListAdapter_ = primAdapter;

    Drawing::Rect rect(0, 0, 100, 100);
    adapter->DrawRangeImpl(paintFilterCanvas, rect, 0, 1);
    EXPECT_TRUE(drawable->isDirty_);
}

HWTEST_F(RSRenderNodeDrawableAdapterPrimitiveTest, DrawRangeImplWithNullPrimList, TestSize.Level1)
{
    NodeId id = 0;
    auto node = std::make_shared<RSRenderNode>(id);
    auto adapter = std::make_shared<ConcreteRSRenderNodeDrawableAdapter>(node);

    auto drawable = std::make_shared<TestDrawableForOnDrawPrimitive>(true);
    drawable->isDirty_ = false;
    drawable->primList_ = nullptr;
    adapter->drawCmdList_.emplace_back(drawable);

    Drawing::Canvas canvas;
    RSPaintFilterCanvas paintFilterCanvas(&canvas);
    auto primAdapter = std::make_shared<PrimListAdapter>();
    primAdapter->PrimDrawResume();
    PrimitiveDirtyBitmap selfBitmap;
    primAdapter->selfPrimDirtyBitmap_ = &selfBitmap;
    paintFilterCanvas.primListAdapter_ = primAdapter;

    Drawing::Rect rect(0, 0, 100, 100);
    adapter->DrawRangeImpl(paintFilterCanvas, rect, 0, 1);
    EXPECT_TRUE(true);
}

HWTEST_F(RSRenderNodeDrawableAdapterPrimitiveTest, DrawRangeImplWithValidPrimList, TestSize.Level1)
{
    NodeId id = 0;
    auto node = std::make_shared<RSRenderNode>(id);
    auto adapter = std::make_shared<ConcreteRSRenderNodeDrawableAdapter>(node);

    auto drawable = std::make_shared<TestDrawableForOnDrawPrimitive>(true);
    drawable->isDirty_ = false;
    drawable->primList_ = std::make_shared<Drawing::PrimList>();
    adapter->drawCmdList_.emplace_back(drawable);

    Drawing::Canvas canvas;
    RSPaintFilterCanvas paintFilterCanvas(&canvas);
    auto primAdapter = std::make_shared<PrimListAdapter>();
    primAdapter->PrimDrawResume();
    PrimitiveDirtyBitmap selfBitmap;
    primAdapter->selfPrimDirtyBitmap_ = &selfBitmap;
    paintFilterCanvas.primListAdapter_ = primAdapter;

    Drawing::Rect rect(0, 0, 100, 100);
    adapter->DrawRangeImpl(paintFilterCanvas, rect, 0, 1);
    EXPECT_TRUE(true);
}

HWTEST_F(RSRenderNodeDrawableAdapterPrimitiveTest, DrawRangeImplWithDisabledPrimList, TestSize.Level1)
{
    NodeId id = 0;
    auto node = std::make_shared<RSRenderNode>(id);
    auto adapter = std::make_shared<ConcreteRSRenderNodeDrawableAdapter>(node);

    auto drawable = std::make_shared<TestDrawableForOnDrawPrimitive>(true);
    adapter->drawCmdList_.emplace_back(drawable);

    Drawing::Canvas canvas;
    RSPaintFilterCanvas paintFilterCanvas(&canvas);
    auto primAdapter = std::make_shared<PrimListAdapter>();
    PrimitiveDirtyBitmap selfBitmap;
    primAdapter->selfPrimDirtyBitmap_ = &selfBitmap;
    primAdapter->PrimDrawSuspend();
    paintFilterCanvas.primListAdapter_ = primAdapter;

    Drawing::Rect rect(0, 0, 100, 100);
    adapter->DrawRangeImpl(paintFilterCanvas, rect, 0, 1);
    EXPECT_TRUE(true);
}

HWTEST_F(RSRenderNodeDrawableAdapterPrimitiveTest, DrawRangeImplWithDirtyAdapter, TestSize.Level1)
{
    NodeId id = 0;
    auto node = std::make_shared<RSRenderNode>(id);
    auto adapter = std::make_shared<ConcreteRSRenderNodeDrawableAdapter>(node);

    auto drawable = std::make_shared<TestDrawableForOnDrawPrimitive>(true);
    drawable->isDirty_ = false;
    drawable->primList_ = std::make_shared<Drawing::PrimList>();
    adapter->drawCmdList_.emplace_back(drawable);

    Drawing::Canvas canvas;
    RSPaintFilterCanvas paintFilterCanvas(&canvas);
    auto primAdapter = std::make_shared<PrimListAdapter>();
    primAdapter->PrimDrawResume();
    PrimitiveDirtyBitmap selfBitmap;
    selfBitmap.set(static_cast<int>(PrimitiveDirtyType::DIRTY));
    primAdapter->selfPrimDirtyBitmap_ = &selfBitmap;
    paintFilterCanvas.primListAdapter_ = primAdapter;

    Drawing::Rect rect(0, 0, 100, 100);
    adapter->DrawRangeImpl(paintFilterCanvas, rect, 0, 1);
    EXPECT_TRUE(true);
}
} // namespace OHOS::Rosen
#endif
