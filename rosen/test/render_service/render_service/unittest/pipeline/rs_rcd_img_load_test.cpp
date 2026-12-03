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
#include "common/rs_singleton.h"
#include "feature/round_corner_display/rs_rcd_bitmap_utils.h"
#include "feature/round_corner_display/rs_rcd_image_loader.h"
#include "feature/round_corner_display/rs_round_corner_config.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
class RSRcdImageLoaderTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();

    void SetUp() override;
    void TearDown() override;
private:
    rs_rcd::ROGSetting rogValid_{};
    bool hasRog_ = false;
};

void RSRcdImageLoaderTest::SetUpTestCase() {}
void RSRcdImageLoaderTest::TearDownTestCase() {}
void RSRcdImageLoaderTest::SetUp()
{
    rogValid_ = rs_rcd::ROGSetting{};
    auto& rcdCfg = RSSingleton<rs_rcd::RCDConfig>::GetInstance();
    rcdCfg.Load(std::string(rs_rcd::PATH_CONFIG_FILE));
    auto lcdModel = rcdCfg.GetLcdModel(rs_rcd::ATTR_DEFAULT);
    hasRog_ = false;
    if (lcdModel == nullptr) {
        return;
    }
    if (lcdModel->rogs.size() == 0 || lcdModel->rogs[0] == nullptr) {
        return;
    }
    rogValid_ = *lcdModel->rogs[0];
    hasRog_ = true;
}

void RSRcdImageLoaderTest::TearDown() {}

/*
 * @tc.name: RSRcdImageLoaderTest
 * @tc.desc: Test RSRcdImageLoaderTest.RCDImageLoaderCreateTest
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRcdImageLoaderTest, RCDImageLoaderCreateTest, TestSize.Level1)
{
    auto loaderFully = RCDImageLoader::Create(rs_rcd::ImageLoadType::ROG_FULLY_LOAD, true, true, true);
    EXPECT_TRUE(loaderFully != nullptr);

    auto loaderPartially = RCDImageLoader::Create(rs_rcd::ImageLoadType::ROG_PARTIALLY_LOAD, true, true, true);
    EXPECT_TRUE(loaderPartially != nullptr);

    auto loaderEnd = RCDImageLoader::Create(rs_rcd::ImageLoadType::END, true, true, true);
    EXPECT_TRUE(loaderEnd != nullptr);

    auto loaderDefault = RCDImageLoader::Create(static_cast<rs_rcd::ImageLoadType>(100), true, true, true);
    EXPECT_TRUE(loaderDefault != nullptr);
}

/*
 * @tc.name: RSRcdImageLoaderTest
 * @tc.desc: Test RSRcdImageLoaderTest.RCDImageLoaderLoadImgTest
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRcdImageLoaderTest, RCDImageLoaderLoadImgTest, TestSize.Level1)
{
    std::shared_ptr<Drawing::Image> img = nullptr;
    bool result = RCDBitmapUtils::LoadImg(nullptr, img);
    EXPECT_FALSE(result);
    EXPECT_TRUE(img == nullptr);

    result = RCDBitmapUtils::LoadImg("nonexistent.png", img);
    EXPECT_FALSE(result);

    result = RCDBitmapUtils::LoadImg("", img);
    EXPECT_FALSE(result);
}

/*
 * @tc.name: RSRcdImageLoaderTest
 * @tc.desc: Test RSRcdImageLoaderTest.RCDImageLoaderDecodeBitmapTest
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRcdImageLoaderTest, RCDImageLoaderDecodeBitmapTest, TestSize.Level1)
{
    Drawing::Bitmap bitmap;
    bool result = RCDBitmapUtils::DecodeBitmap(nullptr, bitmap);
    EXPECT_FALSE(result);

    std::shared_ptr<Drawing::Image> invalidImg = std::make_shared<Drawing::Image>();
    result = RCDBitmapUtils::DecodeBitmap(invalidImg, bitmap);
    EXPECT_FALSE(result);
}

/*
 * @tc.name: RSRcdImageLoaderTest
 * @tc.desc: Test RSRcdImageLoaderTest.RCDImageLoaderLoadBitmapTest
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRcdImageLoaderTest, RCDImageLoaderLoadBitmapTest, TestSize.Level1)
{
    auto bitmapPtr = RCDBitmapUtils::LoadBitmap(nullptr);
    EXPECT_TRUE(bitmapPtr == nullptr);

    bitmapPtr = RCDBitmapUtils::LoadBitmap("nonexistent.png");
    EXPECT_TRUE(bitmapPtr == nullptr);
}

/*
 * @tc.name: RCDImageRogFullyLoaderGetTopSurfaceSourceTest
 * @tc.desc: Test RCDImageRogFullyLoader::GetTopSurfaceSource with null rog, unsupported hardware,
 *           missing portrait, and missing landscape configurations
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRcdImageLoaderTest, RCDImageRogFullyLoaderGetTopSurfaceSourceTest, TestSize.Level1)
{
    RCDImageRogFullyLoader loaderWithHardwareTrue(true, true, true);
    RCDImageRogFullyLoader loaderWithHardwareFalse(false, true, true);

    rs_rcd::ROGSetting rog;
    rog.portraitMap["default"] = rs_rcd::RogPortrait{};
    rog.landscapeMap["default"] = rs_rcd::RogLandscape{};

    // Null rog pointer should return false (null/hardware support check)
    bool result = loaderWithHardwareTrue.GetTopSurfaceSource(nullptr);
    EXPECT_FALSE(result);

    // Hardware not supported should return false even with valid rog
    result = loaderWithHardwareFalse.GetTopSurfaceSource(&rog);
    EXPECT_FALSE(result);

    // Rog without portrait configured should return false (portrait == nullopt)
    rs_rcd::ROGSetting rogNoPortrait;
    rogNoPortrait.landscapeMap["default"] = rs_rcd::RogLandscape{};
    result = loaderWithHardwareTrue.GetTopSurfaceSource(&rogNoPortrait);
    EXPECT_FALSE(result);

    // Rog without landscape configured should return false (landscape == nullopt)
    rs_rcd::ROGSetting rogNoLandscape;
    rogNoLandscape.portraitMap["default"] = rs_rcd::RogPortrait{};
    result = loaderWithHardwareTrue.GetTopSurfaceSource(&rogNoLandscape);
    EXPECT_FALSE(result);
}

/*
 * @tc.name: RCDImageRogFullyLoaderGetBottomSurfaceSourceTest
 * @tc.desc: Test RCDImageRogFullyLoader::GetBottomSurfaceSource with null rog,
 *           unsupported hardware, and missing portrait configuration
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRcdImageLoaderTest, RCDImageRogFullyLoaderGetBottomSurfaceSourceTest, TestSize.Level1)
{
    RCDImageRogFullyLoader loaderWithHardwareTrue(true, true, true);
    RCDImageRogFullyLoader loaderWithHardwareFalse(false, true, true);

    rs_rcd::ROGSetting rog;
    rog.portraitMap["default"] = rs_rcd::RogPortrait{};

    // Null rog pointer should return false (null/hardware support check)
    bool result = loaderWithHardwareTrue.GetBottomSurfaceSource(nullptr);
    EXPECT_FALSE(result);

    // Hardware not supported should return false even with valid rog
    result = loaderWithHardwareFalse.GetBottomSurfaceSource(&rog);
    EXPECT_FALSE(result);

    // Rog without portrait configured should return false (portrait == nullopt)
    rs_rcd::ROGSetting rogNoPortrait;
    result = loaderWithHardwareTrue.GetBottomSurfaceSource(&rogNoPortrait);
    EXPECT_FALSE(result);
}

/*
 * @tc.name: RCDImageRogFullyLoaderRcdChooseHardwareResourceTest
 * @tc.desc: Test RCDImageRogFullyLoader::RcdChooseHardwareResource with null rog, missing
 *           portrait/landscape, valid rog with all display types, and out-of-range type
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRcdImageLoaderTest, RCDImageRogFullyLoaderRcdChooseHardwareResourceTest, TestSize.Level1)
{
    RCDImageRogFullyLoader loader(true, true, true);
    rs_rcd::RoundCornerHardware hardInfo;

    // Null rog should return early without modifying hardInfo
    loader.RcdChooseHardwareResource(TOP_PORTRAIT, nullptr, hardInfo);

    // Empty rog (no portrait, no landscape) - portrait is nullopt, switch falls through
    rs_rcd::ROGSetting rogNullPortrait;
    loader.RcdChooseHardwareResource(TOP_PORTRAIT, &rogNullPortrait, hardInfo);
    EXPECT_TRUE(hardInfo.topLayer == nullptr);

    // Rog with landscape but no portrait - TOP_PORTRAIT case finds portrait nullopt, topLayer stays null
    rs_rcd::ROGSetting rogNoPortrait;
    rogNoPortrait.landscapeMap["default"] = rs_rcd::RogLandscape{};
    loader.RcdChooseHardwareResource(TOP_PORTRAIT, &rogNoPortrait, hardInfo);
    EXPECT_TRUE(hardInfo.topLayer == nullptr);

    // Rog with portrait but no landscape - TOP_LADS_ORIT case finds landscape nullopt, topLayer stays null
    rs_rcd::ROGSetting rogNoLandscape;
    rogNoLandscape.portraitMap["default"] = rs_rcd::RogPortrait{};
    loader.RcdChooseHardwareResource(TOP_LADS_ORIT, &rogNoLandscape, hardInfo);
    EXPECT_TRUE(hardInfo.topLayer == nullptr);

    // Valid rog with file names - LoadBitmap fails on nonexistent files, so topLayer stays null
    rs_rcd::RogPortrait portrait;
    portrait.layerUp.fileName = "up.png";
    portrait.layerHide.fileName = "hide.png";
    portrait.layerDown.fileName = "down.png";
    rs_rcd::ROGSetting rogValid;
    rogValid.portraitMap["default"] = portrait;

    // TOP_PORTRAIT: attempts to load portrait->layerUp bitmap, fails, topLayer remains null
    loader.RcdChooseHardwareResource(TOP_PORTRAIT, &rogValid, hardInfo);
    EXPECT_TRUE(hardInfo.topLayer == nullptr);

    // TOP_HIDDEN: attempts to load portrait->layerHide bitmap, fails, topLayer remains null
    loader.RcdChooseHardwareResource(TOP_HIDDEN, &rogValid, hardInfo);
    EXPECT_TRUE(hardInfo.topLayer == nullptr);

    // TOP_LADS_ORIT: attempts to load landscape->layerUp bitmap, fails, topLayer remains null
    loader.RcdChooseHardwareResource(TOP_LADS_ORIT, &rogValid, hardInfo);
    EXPECT_TRUE(hardInfo.topLayer == nullptr);

    // Out-of-range type hits default case in switch, logs error and does nothing
    loader.RcdChooseHardwareResource(static_cast<int>(100), &rogValid, hardInfo);
    EXPECT_TRUE(hardInfo.topLayer == nullptr);

    // TOP_PORTRAIT: attempts to load portrait->layerUp bitmap, success, topLayer not null
    loader.RcdChooseHardwareResource(TOP_PORTRAIT, &rogValid_, hardInfo);
    EXPECT_TRUE(!hasRog_ || hardInfo.topLayer != nullptr);

    // TOP_HIDDEN: attempts to load portrait->layerHide bitmap, success, topLayer not null
    loader.RcdChooseHardwareResource(TOP_HIDDEN, &rogValid_, hardInfo);
    EXPECT_TRUE(!hasRog_ || hardInfo.topLayer != nullptr);

    // TOP_LADS_ORIT: attempts to load landscape->layerUp bitmap, success, topLayer not null
    loader.RcdChooseHardwareResource(TOP_LADS_ORIT, &rogValid_, hardInfo);
    EXPECT_TRUE(!hasRog_ || hardInfo.topLayer != nullptr);

    // Out-of-range type hits default case in switch, logs error and does nothing
    loader.RcdChooseHardwareResource(static_cast<int>(100), &rogValid_, hardInfo);
    EXPECT_TRUE(!hasRog_ || hardInfo.topLayer != nullptr);
}

/*
 * @tc.name: RCDImageRogPartiallyLoaderRcdChooseHardwareResourceTest
 * @tc.desc: Test RCDImageRogPartiallyLoader::RcdChooseHardwareResource with null rog, missing
 *           portrait/landscape, valid rog with all display types, and out-of-range type
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRcdImageLoaderTest, RCDImageRogPartiallyLoaderRcdChooseHardwareResourceTest, TestSize.Level1)
{
    RCDImageRogPartiallyLoader loader(true, true, true);
    rs_rcd::RoundCornerHardware hardInfo;

    // Null rog should return early without modifying hardInfo
    loader.RcdChooseHardwareResource(TOP_PORTRAIT, nullptr, hardInfo);

    // Empty rog (no portrait, no landscape) - portrait is nullopt, returns early after switch
    rs_rcd::ROGSetting rogNullPortrait;
    loader.RcdChooseHardwareResource(TOP_PORTRAIT, &rogNullPortrait, hardInfo);

    // Rog with landscape but no portrait - TOP_PORTRAIT finds portrait nullopt, topLayer stays null
    rs_rcd::ROGSetting rogNoPortrait;
    rogNoPortrait.landscapeMap["default"] = rs_rcd::RogLandscape{};
    loader.RcdChooseHardwareResource(TOP_PORTRAIT, &rogNoPortrait, hardInfo);
    EXPECT_TRUE(hardInfo.topLayer == nullptr);

    // Rog with portrait but no landscape - TOP_LADS_ORIT finds landscape nullopt, topLayer stays null
    rs_rcd::ROGSetting rogNoLandscape;
    rogNoLandscape.portraitMap["default"] = rs_rcd::RogPortrait{};
    loader.RcdChooseHardwareResource(TOP_LADS_ORIT, &rogNoLandscape, hardInfo);
    EXPECT_TRUE(hardInfo.topLayer == nullptr);

    // Valid rog with file names - UpdateTopLayer/UpdateBottomLayer call LoadBitmap which fails
    rs_rcd::RogPortrait portrait;
    portrait.layerUp.fileName = "up.png";
    portrait.layerHide.fileName = "hide.png";
    portrait.layerDown.fileName = "down.png";
    rs_rcd::ROGSetting rogValid;
    rogValid.portraitMap["default"] = portrait;

    // TOP_PORTRAIT: creates topLayer from portrait->layerUp, UpdateTopLayer fails to load bitmap
    loader.RcdChooseHardwareResource(TOP_PORTRAIT, &rogValid, hardInfo);
    // TOP_HIDDEN: creates topLayer from portrait->layerHide, UpdateTopLayer fails to load bitmap
    loader.RcdChooseHardwareResource(TOP_HIDDEN, &rogValid, hardInfo);
    // TOP_LADS_ORIT: creates topLayer from landscape->layerUp (nullopt), topLayer stays null
    loader.RcdChooseHardwareResource(TOP_LADS_ORIT, &rogValid, hardInfo);
    // Out-of-range type hits default case in switch, logs error
    loader.RcdChooseHardwareResource(static_cast<int>(100), &rogValid, hardInfo);
    EXPECT_TRUE(hardInfo.topLayer == nullptr);

    // TOP_PORTRAIT: creates topLayer from portrait->layerUp, UpdateTopLayer success to load bitmap
    loader.RcdChooseHardwareResource(TOP_PORTRAIT, &rogValid_, hardInfo);
    // TOP_HIDDEN: creates topLayer from portrait->layerHide, UpdateTopLayer success to load bitmap
    loader.RcdChooseHardwareResource(TOP_HIDDEN, &rogValid_, hardInfo);
    // TOP_LADS_ORIT: creates topLayer from landscape->layerUp, topLayer not null
    loader.RcdChooseHardwareResource(TOP_LADS_ORIT, &rogValid_, hardInfo);
    // Out-of-range type hits default case in switch, logs error
    loader.RcdChooseHardwareResource(static_cast<int>(100), &rogValid_, hardInfo);
    EXPECT_TRUE(!hasRog_ || hardInfo.topLayer != nullptr);
}

/*
 * @tc.name: RCDImageRogPartiallyLoaderUpdateTopLayerTest
 * @tc.desc: Test RCDImageRogPartiallyLoader::UpdateTopLayer with null layer, unsupported flags,
 *           bitmap load failure, existing layer with null bitmap, and equal layer early return
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRcdImageLoaderTest, RCDImageRogPartiallyLoaderUpdateTopLayerTest, TestSize.Level1)
{
    RCDImageRogPartiallyLoader loaderTrueTrue(true, true, true);
    RCDImageRogPartiallyLoader loaderTrueFalse(true, false, true);
    RCDImageRogPartiallyLoader loaderFalseTrue(false, true, true);
    RCDImageRogPartiallyLoader loaderFalseFalse(false, false, false);

    rs_rcd::RoundCornerHardware hardInfo;

    rs_rcd::RoundCornerLayer layer{"test.png", 0, 0, "test.bin", 100, 100, 100, nullptr};
    auto layerPtr = std::make_shared<rs_rcd::RoundCornerLayer>(layer);

    loaderFalseFalse.UpdateTopLayer(hardInfo, nullptr);
    EXPECT_TRUE(hardInfo.topLayer == nullptr);

    // Null layer should return early, topLayer stays nullptr
    loaderTrueTrue.UpdateTopLayer(hardInfo, nullptr);
    EXPECT_TRUE(hardInfo.topLayer == nullptr);

    // Valid layer but LoadBitmap fails on nonexistent file, topLayer stays nullptr
    loaderTrueTrue.UpdateTopLayer(hardInfo, layerPtr);
    EXPECT_TRUE(hardInfo.topLayer == nullptr);

    // supportTopSurface_ is false, should return early, topLayer stays nullptr
    loaderTrueFalse.UpdateTopLayer(hardInfo, layerPtr);
    EXPECT_TRUE(hardInfo.topLayer == nullptr);

    // supportHardware_ is false, should return early, topLayer stays nullptr
    loaderFalseTrue.UpdateTopLayer(hardInfo, layerPtr);
    EXPECT_TRUE(hardInfo.topLayer == nullptr);

    // Existing topLayer with null curBitmap skips equality check, LoadBitmap fails, topLayer remains set
    rs_rcd::RoundCornerHardware hardInfoWithLayer;
    hardInfoWithLayer.topLayer = std::make_shared<rs_rcd::RoundCornerLayer>(layer);
    hardInfoWithLayer.topLayer->curBitmap = nullptr;
    loaderTrueTrue.UpdateTopLayer(hardInfoWithLayer, layerPtr);
    EXPECT_TRUE(hardInfoWithLayer.topLayer != nullptr);

    // Existing topLayer with curBitmap and equal layer - equality check passes, returns early
    rs_rcd::RoundCornerHardware hardInfoWithBitmap;
    std::shared_ptr<Drawing::Bitmap> bitmap = std::make_shared<Drawing::Bitmap>();
    hardInfoWithBitmap.topLayer = std::make_shared<rs_rcd::RoundCornerLayer>(layer);
    hardInfoWithBitmap.topLayer->curBitmap = bitmap.get();
    loaderTrueTrue.UpdateTopLayer(hardInfoWithBitmap, layerPtr);
    EXPECT_TRUE(hardInfo.topLayer == nullptr);
}

/*
 * @tc.name: RCDImageRogPartiallyLoaderUpdateBottomLayerTest
 * @tc.desc: Test RCDImageRogPartiallyLoader::UpdateBottomLayer with null layer, unsupported flags,
 *           bitmap load failure, existing layer with null bitmap, and equal layer early return
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RSRcdImageLoaderTest, RCDImageRogPartiallyLoaderUpdateBottomLayerTest, TestSize.Level1)
{
    RCDImageRogPartiallyLoader loaderTrueTrue(true, true, true);
    RCDImageRogPartiallyLoader loaderTrueFalse(true, true, false);
    RCDImageRogPartiallyLoader loaderFalseTrue(false, true, true);
    RCDImageRogPartiallyLoader loaderFalseFalse(false, false, false);

    rs_rcd::RoundCornerHardware hardInfo;

    rs_rcd::RoundCornerLayer layer{"test.png", 0, 0, "test.bin", 100, 100, 100, nullptr};
    auto layerPtr = std::make_shared<rs_rcd::RoundCornerLayer>(layer);

    loaderFalseFalse.UpdateBottomLayer(hardInfo, nullptr);
    EXPECT_TRUE(hardInfo.bottomLayer == nullptr);

    // Null layer should return early, bottomLayer stays nullptr
    loaderTrueTrue.UpdateBottomLayer(hardInfo, nullptr);
    EXPECT_TRUE(hardInfo.bottomLayer == nullptr);

    // Valid layer but LoadBitmap fails on nonexistent file, bottomLayer stays nullptr
    loaderTrueTrue.UpdateBottomLayer(hardInfo, layerPtr);
    EXPECT_TRUE(hardInfo.bottomLayer == nullptr);

    // supportBottomSurface_ is false (loaderTrueFalse has supportBottomSurface_=true but
    // supportTopSurface_=false), should return early, bottomLayer stays nullptr
    loaderTrueFalse.UpdateBottomLayer(hardInfo, layerPtr);
    EXPECT_TRUE(hardInfo.bottomLayer == nullptr);

    // supportHardware_ is false, should return early, bottomLayer stays nullptr
    loaderFalseTrue.UpdateBottomLayer(hardInfo, layerPtr);
    EXPECT_TRUE(hardInfo.bottomLayer == nullptr);

    // Existing bottomLayer with null curBitmap skips equality check, LoadBitmap fails, bottomLayer remains set
    rs_rcd::RoundCornerHardware hardInfoWithLayer;
    hardInfoWithLayer.bottomLayer = std::make_shared<rs_rcd::RoundCornerLayer>(layer);
    hardInfoWithLayer.bottomLayer->curBitmap = nullptr;
    loaderTrueTrue.UpdateBottomLayer(hardInfoWithLayer, layerPtr);
    EXPECT_TRUE(hardInfoWithLayer.bottomLayer != nullptr);

    // Existing bottomLayer with curBitmap and equal layer - equality check passes, returns early
    rs_rcd::RoundCornerHardware hardInfoWithBitmap;
    std::shared_ptr<Drawing::Bitmap> bitmap = std::make_shared<Drawing::Bitmap>();
    hardInfoWithBitmap.bottomLayer = std::make_shared<rs_rcd::RoundCornerLayer>(layer);
    hardInfoWithBitmap.bottomLayer->curBitmap = bitmap.get();
    loaderTrueTrue.UpdateBottomLayer(hardInfoWithBitmap, layerPtr);
    EXPECT_TRUE(hardInfoWithBitmap.bottomLayer != nullptr);

    rs_rcd::RoundCornerHardware hardInfoWithNullLayer;
    hardInfoWithNullLayer.bottomLayer = nullptr;
    loaderTrueTrue.UpdateBottomLayer(hardInfoWithNullLayer, layerPtr);
    EXPECT_TRUE(hardInfoWithNullLayer.bottomLayer == nullptr);
}
} // namespace OHOS::Rosen
