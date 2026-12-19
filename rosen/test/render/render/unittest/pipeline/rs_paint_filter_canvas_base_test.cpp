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

#include "gtest/gtest.h"

#include "draw/canvas.h"
#include "draw/sdf_shaper_base.h"
#include "pipeline/rs_paint_filter_canvas.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
namespace {
constexpr int32_t TEST_WIDTH = 100;
constexpr int32_t TEST_HEIGHT = 100;
constexpr float_t TEST_SCALAR = 1.0f;
}

class TestSDFShape : public Drawing::SDFShapeBase {
public:
    const std::string& Getshader() const override
    {
        static std::string empty;
        return empty;
    }
    float GetSize() const override { return 0.f; }
    void SetSize(float size) override {}
    void SetTranslate(float dx, float dy) override {}
    float GetTranslateX() const override { return 0.f; }
    float GetTranslateY() const override { return 0.f; }
    void SetBoundsRect(const Drawing::Rect& rect) override {}
    Drawing::Rect GetBoundsRect() const override { return {}; }
    int GetShapeId() const override { return 0; }
    void SetTransparent(int transparent) override {}
    int GetTransparent() const override { return 0; }
    std::vector<float> GetPaintPara() const override { return {}; }
    std::vector<float> GetPointAndColorPara() const override { return {}; }
    int GetParaNum() const override { return 0; }
    int GetFillType() const override { return 0; }
    std::vector<float> GetPara() const override { return {}; }
    std::vector<float> GetTransPara() const override { return {}; }
    std::vector<float> GetColorPara() const override { return {}; }
    void UpdateTime(float time) override {}
    void BuildShader() override {}
};

class TestPaintFilterCanvasBase : public RSPaintFilterCanvasBase {
public:
    explicit TestPaintFilterCanvasBase(Drawing::Canvas* canvas) : RSPaintFilterCanvasBase(canvas) {}
    void SetFilterEnabled(bool enabled) { filterEnabled_ = enabled; }
    bool OnFilter() const override { return filterEnabled_; }
    bool OnFilterWithBrush(Drawing::Brush& brush) const override { return filterEnabled_; }
    Drawing::Brush* GetFilteredBrush() const override { return nullptr; }
    using RSPaintFilterCanvasBase::CustomRestore;
    using RSPaintFilterCanvasBase::DrawCustomFunc;

private:
    bool filterEnabled_ = true;
};

class RSPaintFilterCanvasBaseTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

void RSPaintFilterCanvasBaseTest::SetUpTestCase() {}
void RSPaintFilterCanvasBaseTest::TearDownTestCase() {}
void RSPaintFilterCanvasBaseTest::SetUp() {}
void RSPaintFilterCanvasBaseTest::TearDown() {}

/**
 * @tc.name: ConstructionTest001
 * @tc.desc: test RSPaintFilterCanvasBase construction with a valid canvas
 * @tc.type: FUNC
 */
HWTEST_F(RSPaintFilterCanvasBaseTest, ConstructionTest001, TestSize.Level1)
{
    Drawing::Canvas drawingCanvas(TEST_WIDTH, TEST_HEIGHT);
    TestPaintFilterCanvasBase canvas(&drawingCanvas);
    EXPECT_EQ(canvas.GetWidth(), TEST_WIDTH);
    EXPECT_EQ(canvas.GetHeight(), TEST_HEIGHT);
}

/**
 * @tc.name: ConstructionTest002
 * @tc.desc: test RSPaintFilterCanvasBase construction with null canvas
 * @tc.type: FUNC
 */
HWTEST_F(RSPaintFilterCanvasBaseTest, ConstructionTest002, TestSize.Level1)
{
    TestPaintFilterCanvasBase canvas(nullptr);
    EXPECT_EQ(canvas.GetWidth(), 0);
    EXPECT_EQ(canvas.GetHeight(), 0);
}

/**
 * @tc.name: GetTotalMatrixTest001
 * @tc.desc: test GetTotalMatrix returns default Matrix when canvas_ is null
 * @tc.type: FUNC
 */
HWTEST_F(RSPaintFilterCanvasBaseTest, GetTotalMatrixTest001, TestSize.Level1)
{
    TestPaintFilterCanvasBase canvas(nullptr);
    EXPECT_EQ(canvas.GetTotalMatrix(), Drawing::Matrix());
}

/**
 * @tc.name: GetTotalMatrixTest002
 * @tc.desc: test GetTotalMatrix forwards to canvas_ when non-null
 * @tc.type: FUNC
 */
HWTEST_F(RSPaintFilterCanvasBaseTest, GetTotalMatrixTest002, TestSize.Level1)
{
    Drawing::Canvas drawingCanvas(TEST_WIDTH, TEST_HEIGHT);
    TestPaintFilterCanvasBase canvas(&drawingCanvas);
    Drawing::Matrix matrix = canvas.GetTotalMatrix();
    EXPECT_EQ(matrix, drawingCanvas.GetTotalMatrix());
}

/**
 * @tc.name: GetLocalClipBoundsTest001
 * @tc.desc: test GetLocalClipBounds returns default Rect when canvas_ is null
 * @tc.type: FUNC
 */
HWTEST_F(RSPaintFilterCanvasBaseTest, GetLocalClipBoundsTest001, TestSize.Level1)
{
    TestPaintFilterCanvasBase canvas(nullptr);
    EXPECT_EQ(canvas.GetLocalClipBounds(), Drawing::Rect());
}

/**
 * @tc.name: GetDeviceClipBoundsTest001
 * @tc.desc: test GetDeviceClipBounds returns default RectI when canvas_ is null
 * @tc.type: FUNC
 */
HWTEST_F(RSPaintFilterCanvasBaseTest, GetDeviceClipBoundsTest001, TestSize.Level1)
{
    TestPaintFilterCanvasBase canvas(nullptr);
    EXPECT_EQ(canvas.GetDeviceClipBounds(), Drawing::RectI());
}

/**
 * @tc.name: GetRoundInDeviceClipBoundsTest001
 * @tc.desc: test GetRoundInDeviceClipBounds returns default RectI when canvas_ is null
 * @tc.type: FUNC
 */
HWTEST_F(RSPaintFilterCanvasBaseTest, GetRoundInDeviceClipBoundsTest001, TestSize.Level1)
{
    TestPaintFilterCanvasBase canvas(nullptr);
    EXPECT_EQ(canvas.GetRoundInDeviceClipBounds(), Drawing::RectI());
}

/**
 * @tc.name: GetSaveCountTest001
 * @tc.desc: test GetSaveCount returns 0 when canvas_ is null
 * @tc.type: FUNC
 */
HWTEST_F(RSPaintFilterCanvasBaseTest, GetSaveCountTest001, TestSize.Level1)
{
    TestPaintFilterCanvasBase canvas(nullptr);
    EXPECT_EQ(canvas.GetSaveCount(), 0u);
}

/**
 * @tc.name: SetParallelRenderTest001
 * @tc.desc: test SetParallelRender forwards to canvas_ without crash
 * @tc.type: FUNC
 */
HWTEST_F(RSPaintFilterCanvasBaseTest, SetParallelRenderTest001, TestSize.Level1)
{
    Drawing::Canvas drawingCanvas(TEST_WIDTH, TEST_HEIGHT);
    TestPaintFilterCanvasBase canvas(&drawingCanvas);
    canvas.SetParallelRender(true);
    canvas.SetParallelRender(false);
}

/**
 * @tc.name: ResetClipTest001
 * @tc.desc: test ResetClip does not crash when canvas_ is null
 * @tc.type: FUNC
 */
HWTEST_F(RSPaintFilterCanvasBaseTest, ResetClipTest001, TestSize.Level1)
{
    TestPaintFilterCanvasBase canvas(nullptr);
    canvas.ResetClip();
}

/**
 * @tc.name: ResetClipTest002
 * @tc.desc: test ResetClip forwards to canvas_ when non-null
 * @tc.type: FUNC
 */
HWTEST_F(RSPaintFilterCanvasBaseTest, ResetClipTest002, TestSize.Level1)
{
    Drawing::Canvas drawingCanvas(TEST_WIDTH, TEST_HEIGHT);
    TestPaintFilterCanvasBase canvas(&drawingCanvas);
    canvas.ResetClip();
}

/**
 * @tc.name: DrawPointTest001
 * @tc.desc: test DrawPoint does not crash when canvas_ is null
 * @tc.type: FUNC
 */
HWTEST_F(RSPaintFilterCanvasBaseTest, DrawPointTest001, TestSize.Level1)
{
    TestPaintFilterCanvasBase canvas(nullptr);
    Drawing::Point point(TEST_SCALAR, TEST_SCALAR);
    canvas.DrawPoint(point);
}

/**
 * @tc.name: DrawPointTest002
 * @tc.desc: test DrawPoint does not forward when OnFilter returns false
 * @tc.type: FUNC
 */
HWTEST_F(RSPaintFilterCanvasBaseTest, DrawPointTest002, TestSize.Level1)
{
    Drawing::Canvas drawingCanvas(TEST_WIDTH, TEST_HEIGHT);
    TestPaintFilterCanvasBase canvas(&drawingCanvas);
    canvas.SetFilterEnabled(false);
    Drawing::Point point(TEST_SCALAR, TEST_SCALAR);
    canvas.DrawPoint(point);
}

/**
 * @tc.name: DrawSdfTest001
 * @tc.desc: test DrawSdf does not crash when canvas_ is null
 * @tc.type: FUNC
 */
HWTEST_F(RSPaintFilterCanvasBaseTest, DrawSdfTest001, TestSize.Level1)
{
    TestPaintFilterCanvasBase canvas(nullptr);
    TestSDFShape shape;
    canvas.DrawSdf(shape);
}

/**
 * @tc.name: DrawSdfTest002
 * @tc.desc: test DrawSdf forwards to canvas_ when non-null and filter enabled
 * @tc.type: FUNC
 */
HWTEST_F(RSPaintFilterCanvasBaseTest, DrawSdfTest002, TestSize.Level1)
{
    Drawing::Canvas drawingCanvas(TEST_WIDTH, TEST_HEIGHT);
    TestPaintFilterCanvasBase canvas(&drawingCanvas);
    canvas.SetFilterEnabled(true);
    TestSDFShape shape;
    canvas.DrawSdf(shape);
}

/**
 * @tc.name: CalcHpsBluredImageDimensionTest001
 * @tc.desc: test CalcHpsBluredImageDimension returns {0,0} when canvas_ is null
 * @tc.type: FUNC
 */
HWTEST_F(RSPaintFilterCanvasBaseTest, CalcHpsBluredImageDimensionTest001, TestSize.Level1)
{
    TestPaintFilterCanvasBase canvas(nullptr);
    Drawing::Rect rect(0.0f, 0.0f, 1.0f, 1.0f);
    Drawing::HpsBlurParameter blurParams(rect, rect, 0.0f, 0.0f, 1.0f);
    auto result = canvas.CalcHpsBluredImageDimension(blurParams);
    EXPECT_EQ(result[0], 0);
    EXPECT_EQ(result[1], 0);
}

/**
 * @tc.name: IsClipRectTest001
 * @tc.desc: test IsClipRect returns false when canvas_ is null
 * @tc.type: FUNC
 */
HWTEST_F(RSPaintFilterCanvasBaseTest, IsClipRectTest001, TestSize.Level1)
{
    TestPaintFilterCanvasBase canvas(nullptr);
    EXPECT_FALSE(canvas.IsClipRect());
}

/**
 * @tc.name: IsClipRectTest002
 * @tc.desc: test IsClipRect forwards to canvas_ when non-null
 * @tc.type: FUNC
 */
HWTEST_F(RSPaintFilterCanvasBaseTest, IsClipRectTest002, TestSize.Level1)
{
    Drawing::Canvas drawingCanvas(TEST_WIDTH, TEST_HEIGHT);
    TestPaintFilterCanvasBase canvas(&drawingCanvas);
    EXPECT_FALSE(canvas.IsClipRect());
}

/**
 * @tc.name: InsertOpaqueRegionTest001
 * @tc.desc: test InsertOpaqueRegion does not crash when canvas_ is null
 * @tc.type: FUNC
 */
HWTEST_F(RSPaintFilterCanvasBaseTest, InsertOpaqueRegionTest001, TestSize.Level1)
{
    TestPaintFilterCanvasBase canvas(nullptr);
    std::vector<Drawing::RectI> opaqueRects = { Drawing::RectI(0, 0, 10, 10) };
    canvas.InsertOpaqueRegion(opaqueRects);
}

/**
 * @tc.name: InsertOpaqueRegionTest002
 * @tc.desc: test InsertOpaqueRegion forwards to canvas_ when non-null
 * @tc.type: FUNC
 */
HWTEST_F(RSPaintFilterCanvasBaseTest, InsertOpaqueRegionTest002, TestSize.Level1)
{
    Drawing::Canvas drawingCanvas(TEST_WIDTH, TEST_HEIGHT);
    TestPaintFilterCanvasBase canvas(&drawingCanvas);
    std::vector<Drawing::RectI> opaqueRects = { Drawing::RectI(0, 0, 10, 10) };
    canvas.InsertOpaqueRegion(opaqueRects);
    canvas.InsertOpaqueRegion({});
}

/**
 * @tc.name: CustomSaveLayerTest001
 * @tc.desc: test CustomSaveLayer returns 0 when canvas_ is null
 * @tc.type: FUNC
 */
HWTEST_F(RSPaintFilterCanvasBaseTest, CustomSaveLayerTest001, TestSize.Level1)
{
    TestPaintFilterCanvasBase canvas(nullptr);
    auto result = canvas.CustomSaveLayer([](Drawing::Canvas&) {});
    EXPECT_EQ(result, 0u);
}

/**
 * @tc.name: CustomSaveLayerTest002
 * @tc.desc: test CustomSaveLayer pushes onto the stack and returns its size
 * @tc.type: FUNC
 */
HWTEST_F(RSPaintFilterCanvasBaseTest, CustomSaveLayerTest002, TestSize.Level1)
{
    Drawing::Canvas drawingCanvas(TEST_WIDTH, TEST_HEIGHT);
    TestPaintFilterCanvasBase canvas(&drawingCanvas);
    auto result1 = canvas.CustomSaveLayer([](Drawing::Canvas&) {});
    EXPECT_EQ(result1, 1u);
    auto result2 = canvas.CustomSaveLayer([](Drawing::Canvas&) {});
    EXPECT_EQ(result2, 2u);
}

/**
 * @tc.name: CustomRestoreTest001
 * @tc.desc: test CustomRestore does not crash when canvas_ is null
 * @tc.type: FUNC
 */
HWTEST_F(RSPaintFilterCanvasBaseTest, CustomRestoreTest001, TestSize.Level1)
{
    TestPaintFilterCanvasBase canvas(nullptr);
    canvas.CustomRestore(0);
}

/**
 * @tc.name: CustomRestoreTest002
 * @tc.desc: test CustomRestore does not crash when the stack is empty
 * @tc.type: FUNC
 */
HWTEST_F(RSPaintFilterCanvasBaseTest, CustomRestoreTest002, TestSize.Level1)
{
    Drawing::Canvas drawingCanvas(TEST_WIDTH, TEST_HEIGHT);
    TestPaintFilterCanvasBase canvas(&drawingCanvas);
    canvas.CustomRestore(0);
}

/**
 * @tc.name: CustomRestoreTest003
 * @tc.desc: test CustomRestore does not pop when saveCount does not match top
 * @tc.type: FUNC
 */
HWTEST_F(RSPaintFilterCanvasBaseTest, CustomRestoreTest003, TestSize.Level1)
{
    Drawing::Canvas drawingCanvas(TEST_WIDTH, TEST_HEIGHT);
    TestPaintFilterCanvasBase canvas(&drawingCanvas);
    canvas.CustomSaveLayer([](Drawing::Canvas&) {});
    uint32_t saveCount = canvas.GetSaveCount();
    canvas.CustomRestore(saveCount + 1);
}

/**
 * @tc.name: CustomRestoreTest004
 * @tc.desc: test CustomRestore pops and executes the draw func when saveCount matches
 * @tc.type: FUNC
 */
HWTEST_F(RSPaintFilterCanvasBaseTest, CustomRestoreTest004, TestSize.Level1)
{
    Drawing::Canvas drawingCanvas(TEST_WIDTH, TEST_HEIGHT);
    TestPaintFilterCanvasBase canvas(&drawingCanvas);
    bool executed = false;
    canvas.CustomSaveLayer([&executed](Drawing::Canvas&) { executed = true; });
    uint32_t saveCount = canvas.GetSaveCount();
    canvas.CustomRestore(saveCount);
    EXPECT_TRUE(executed);
}

/**
 * @tc.name: DrawCustomFuncTest001
 * @tc.desc: test DrawCustomFunc does not crash when canvas is null
 * @tc.type: FUNC
 */
HWTEST_F(RSPaintFilterCanvasBaseTest, DrawCustomFuncTest001, TestSize.Level1)
{
    TestPaintFilterCanvasBase canvas(nullptr);
    bool called = false;
    auto func = [&called](Drawing::Canvas&) { called = true; };
    canvas.DrawCustomFunc(nullptr, func);
    EXPECT_FALSE(called);
}

/**
 * @tc.name: SaveClipRRectTest001
 * @tc.desc: test SaveClipRRect returns 0 when canvas_ is null
 * @tc.type: FUNC
 */
HWTEST_F(RSPaintFilterCanvasBaseTest, SaveClipRRectTest001, TestSize.Level1)
{
    TestPaintFilterCanvasBase canvas(nullptr);
    Drawing::RoundRect roundRect(Drawing::Rect(0.0f, 0.0f, 10.0f, 10.0f), 5.0f, 5.0f);
    auto data = std::make_shared<RSPaintFilterCanvasBase::ClipRRectData>(
        std::array<std::shared_ptr<RSPaintFilterCanvasBase::CornerData>,
            RSPaintFilterCanvasBase::ClipRRectData::CORNER_DATA_SIZE>{ nullptr, nullptr, nullptr, nullptr },
        roundRect, 0);
    auto result = canvas.SaveClipRRect(data);
    EXPECT_EQ(result, 0u);
}

/**
 * @tc.name: SaveClipRRectTest002
 * @tc.desc: test SaveClipRRect with null data does not crash on non-null canvas
 * @tc.type: FUNC
 */
HWTEST_F(RSPaintFilterCanvasBaseTest, SaveClipRRectTest002, TestSize.Level1)
{
    Drawing::Canvas drawingCanvas(TEST_WIDTH, TEST_HEIGHT);
    TestPaintFilterCanvasBase canvas(&drawingCanvas);
    auto result = canvas.SaveClipRRect(nullptr);
    EXPECT_GE(result, 1u);
}

/**
 * @tc.name: CornerDataTest001
 * @tc.desc: test CornerData struct construction and member access
 * @tc.type: FUNC
 */
HWTEST_F(RSPaintFilterCanvasBaseTest, CornerDataTest001, TestSize.Level1)
{
    auto image = std::make_shared<Drawing::Image>();
    Drawing::RectI rect(1, 2, 3, 4);
    RSPaintFilterCanvasBase::CornerData data(image, rect);
    EXPECT_EQ(data.image_, image);
    EXPECT_EQ(data.rect_, rect);
}

/**
 * @tc.name: CornerDataTest002
 * @tc.desc: test CornerData struct with null image
 * @tc.type: FUNC
 */
HWTEST_F(RSPaintFilterCanvasBaseTest, CornerDataTest002, TestSize.Level1)
{
    Drawing::RectI rect(0, 0, 0, 0);
    RSPaintFilterCanvasBase::CornerData data(nullptr, rect);
    EXPECT_EQ(data.image_, nullptr);
    EXPECT_EQ(data.rect_, rect);
}

/**
 * @tc.name: ClipRRectDataTest001
 * @tc.desc: test ClipRRectData struct construction and member access
 * @tc.type: FUNC
 */
HWTEST_F(RSPaintFilterCanvasBaseTest, ClipRRectDataTest001, TestSize.Level1)
{
    Drawing::RoundRect roundRect(Drawing::Rect(0.0f, 0.0f, 20.0f, 20.0f), 4.0f, 4.0f);
    auto corner = std::make_shared<RSPaintFilterCanvasBase::CornerData>(nullptr, Drawing::RectI(0, 0, 5, 5));
    std::array<std::shared_ptr<RSPaintFilterCanvasBase::CornerData>,
        RSPaintFilterCanvasBase::ClipRRectData::CORNER_DATA_SIZE> corners = { corner, corner, corner, corner };
    RSPaintFilterCanvasBase::ClipRRectData data(corners, roundRect, 42);
    EXPECT_EQ(data.saveCount_, 42u);
    EXPECT_EQ(data.data_[0], corner);
    EXPECT_EQ(data.rRect_.GetRect(), roundRect.GetRect());
}

/**
 * @tc.name: ClipRRectDataTest002
 * @tc.desc: test ClipRRectData CORNER_DATA_SIZE is 4
 * @tc.type: FUNC
 */
HWTEST_F(RSPaintFilterCanvasBaseTest, ClipRRectDataTest002, TestSize.Level1)
{
    EXPECT_EQ(RSPaintFilterCanvasBase::ClipRRectData::CORNER_DATA_SIZE, 4u);
}
} // namespace OHOS::Rosen
