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

#include <limits>
#include <variant>

#include "gtest/gtest.h"
#include "property/rs_spatial_effect_def.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
class SpatialEffectDefTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

void SpatialEffectDefTest::SetUpTestCase() {}
void SpatialEffectDefTest::TearDownTestCase() {}
void SpatialEffectDefTest::SetUp() {}
void SpatialEffectDefTest::TearDown() {}

// ==================== DepthCameraPara tests ====================

/**
 * @tc.name: DepthCameraParaEquality001
 * @tc.desc: Verify default DepthCameraPara equals another default
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SpatialEffectDefTest, DepthCameraParaEquality001, TestSize.Level1)
{
    DepthCameraPara para1;
    DepthCameraPara para2;
    EXPECT_TRUE(para1 == para2);
}

/**
 * @tc.name: DepthCameraParaEquality002
 * @tc.desc: Verify DepthCameraPara with same values are equal
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SpatialEffectDefTest, DepthCameraParaEquality002, TestSize.Level1)
{
    DepthCameraPara para1;
    para1.position = {1.0f, 2.0f, 3.0f};
    para1.quaternion = {0.0f, 0.0f, 0.0f, 1.0f};
    para1.yFov = 60.0f;
    para1.zNear = 0.1f;
    para1.zFar = 100.0f;

    DepthCameraPara para2;
    para2.position = {1.0f, 2.0f, 3.0f};
    para2.quaternion = {0.0f, 0.0f, 0.0f, 1.0f};
    para2.yFov = 60.0f;
    para2.zNear = 0.1f;
    para2.zFar = 100.0f;

    EXPECT_TRUE(para1 == para2);
}

/**
 * @tc.name: DepthCameraParaEquality003
 * @tc.desc: Verify DepthCameraPara with different position are not equal
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SpatialEffectDefTest, DepthCameraParaEquality003, TestSize.Level1)
{
    DepthCameraPara para1;
    para1.position = {1.0f, 2.0f, 3.0f};
    DepthCameraPara para2;
    para2.position = {4.0f, 5.0f, 6.0f};
    EXPECT_FALSE(para1 == para2);
}

/**
 * @tc.name: DepthCameraParaEquality004
 * @tc.desc: Verify DepthCameraPara with different yFov are not equal
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SpatialEffectDefTest, DepthCameraParaEquality004, TestSize.Level1)
{
    DepthCameraPara para1;
    para1.yFov = 45.0f;
    DepthCameraPara para2;
    para2.yFov = 90.0f;
    EXPECT_FALSE(para1 == para2);
}

/**
 * @tc.name: DepthCameraParaEquality005
 * @tc.desc: Verify DepthCameraPara with different quaternion are not equal
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SpatialEffectDefTest, DepthCameraParaEquality005, TestSize.Level1)
{
    DepthCameraPara para1;
    para1.quaternion = {0.0f, 0.0f, 0.0f, 1.0f};
    DepthCameraPara para2;
    para2.quaternion = {1.0f, 0.0f, 0.0f, 0.0f};
    EXPECT_FALSE(para1 == para2);
}

// ==================== DepthLightPara tests ====================

/**
 * @tc.name: DepthLightParaEquality001
 * @tc.desc: Verify default DepthLightPara equals another default
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SpatialEffectDefTest, DepthLightParaEquality001, TestSize.Level1)
{
    DepthLightPara para1;
    DepthLightPara para2;
    EXPECT_TRUE(para1 == para2);
}

/**
 * @tc.name: DepthLightParaEquality002
 * @tc.desc: Verify DepthLightPara with same values are equal
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SpatialEffectDefTest, DepthLightParaEquality002, TestSize.Level1)
{
    DepthLightPara para1;
    para1.direction = {0.0f, -1.0f, 0.0f};
    para1.color = {1.0f, 1.0f, 1.0f};
    para1.intensity = 0.8f;

    DepthLightPara para2;
    para2.direction = {0.0f, -1.0f, 0.0f};
    para2.color = {1.0f, 1.0f, 1.0f};
    para2.intensity = 0.8f;

    EXPECT_TRUE(para1 == para2);
}

/**
 * @tc.name: DepthLightParaEquality003
 * @tc.desc: Verify DepthLightPara with different direction are not equal
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SpatialEffectDefTest, DepthLightParaEquality003, TestSize.Level1)
{
    DepthLightPara para1;
    para1.direction = {0.0f, -1.0f, 0.0f};
    DepthLightPara para2;
    para2.direction = {1.0f, 0.0f, 0.0f};
    EXPECT_FALSE(para1 == para2);
}

/**
 * @tc.name: DepthLightParaEquality004
 * @tc.desc: Verify DepthLightPara with different intensity are not equal
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SpatialEffectDefTest, DepthLightParaEquality004, TestSize.Level1)
{
    DepthLightPara para1;
    para1.intensity = 0.5f;
    DepthLightPara para2;
    para2.intensity = 1.0f;
    EXPECT_FALSE(para1 == para2);
}

// ==================== DepthEffectPara tests ====================

/**
 * @tc.name: DepthEffectParaDefaultConstructor001
 * @tc.desc: Verify DepthEffectPara default values
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SpatialEffectDefTest, DepthEffectParaDefaultConstructor001, TestSize.Level1)
{
    DepthEffectPara para;
    EXPECT_FLOAT_EQ(para.depth, 0.0f);
    EXPECT_FLOAT_EQ(para.occlusionWeight, 0.0f);
}

/**
 * @tc.name: DepthEffectParaEquality001
 * @tc.desc: Verify DepthEffectPara operator== with equal values
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SpatialEffectDefTest, DepthEffectParaEquality001, TestSize.Level1)
{
    DepthEffectPara para1;
    para1.depth = 1.0f;
    para1.occlusionWeight = 0.5f;

    DepthEffectPara para2;
    para2.depth = 1.0f;
    para2.occlusionWeight = 0.5f;

    EXPECT_TRUE(para1 == para2);
}

/**
 * @tc.name: DepthEffectParaEquality002
 * @tc.desc: Verify DepthEffectPara operator== with different depth
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SpatialEffectDefTest, DepthEffectParaEquality002, TestSize.Level1)
{
    DepthEffectPara para1;
    para1.depth = 1.0f;
    DepthEffectPara para2;
    para2.depth = 2.0f;
    EXPECT_FALSE(para1 == para2);
}

// ==================== SpatialEffectPara tests ====================

/**
 * @tc.name: SpatialEffectParaDefaultConstructor001
 * @tc.desc: Verify SpatialEffectPara default values
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SpatialEffectDefTest, SpatialEffectParaDefaultConstructor001, TestSize.Level1)
{
    SpatialEffectPara para;
    EXPECT_FLOAT_EQ(para.occlusionWeight, 0.0f);
    EXPECT_EQ(para.spatialEffectMode, SpatialEffectMode::WORLD_XYZ_MODE);
}

/**
 * @tc.name: SpatialEffectParaDefaultCorners
 * @tc.desc: Verify default and partially populated corners survive conversion and assignment.
 * @tc.type: FUNC
 */
HWTEST_F(SpatialEffectDefTest, SpatialEffectParaDefaultCorners, TestSize.Level1)
{
    SpatialEffectPara para;
    const SpatialEffectPara::CornerPositions zeros{};
    EXPECT_EQ(para.corners, zeros);
    para.corners[SpatialEffectPara::LEFT_TOP_INDEX] = Vector3f(1.0f, 1.0f, 1.0f);
    SpatialEffectVariantPara variant(para);
    const auto& corners = std::get<SpatialEffectPara::CornerPositions>(variant.position);
    EXPECT_EQ(corners[SpatialEffectPara::LEFT_TOP_INDEX], Vector3f(1.0f, 1.0f, 1.0f));
    EXPECT_EQ(corners[SpatialEffectPara::RIGHT_TOP_INDEX], Vector3f());
    EXPECT_EQ(corners[SpatialEffectPara::LEFT_BOTTOM_INDEX], Vector3f());
    EXPECT_EQ(corners[SpatialEffectPara::RIGHT_BOTTOM_INDEX], Vector3f());

    SpatialEffectPara copy;
    EXPECT_FALSE(copy == para);
    copy = para;
    EXPECT_EQ(copy, para);
    copy.occlusionWeight = 1.0f;
    EXPECT_FALSE(copy == para);
    copy.occlusionWeight = para.occlusionWeight;
    copy.spatialEffectMode = SpatialEffectMode::NDC_XY_WORLD_Z_MODE;
    EXPECT_FALSE(copy == para);
}

/**
 * @tc.name: SpatialEffectParaCornerAccessors
 * @tc.desc: Verify that mutable and const accessors refer to the corresponding array elements.
 * @tc.type: FUNC
 */
HWTEST_F(SpatialEffectDefTest, SpatialEffectParaCornerAccessors, TestSize.Level1)
{
    SpatialEffectPara para;
    const auto& readOnly = para;
    EXPECT_EQ(&para.LeftTop(), &para.corners[SpatialEffectPara::LEFT_TOP_INDEX]);
    EXPECT_EQ(&readOnly.LeftTop(), &para.corners[SpatialEffectPara::LEFT_TOP_INDEX]);
    EXPECT_EQ(&para.RightTop(), &para.corners[SpatialEffectPara::RIGHT_TOP_INDEX]);
    EXPECT_EQ(&readOnly.RightTop(), &para.corners[SpatialEffectPara::RIGHT_TOP_INDEX]);
    EXPECT_EQ(&para.LeftBottom(), &para.corners[SpatialEffectPara::LEFT_BOTTOM_INDEX]);
    EXPECT_EQ(&readOnly.LeftBottom(), &para.corners[SpatialEffectPara::LEFT_BOTTOM_INDEX]);
    EXPECT_EQ(&para.RightBottom(), &para.corners[SpatialEffectPara::RIGHT_BOTTOM_INDEX]);
    EXPECT_EQ(&readOnly.RightBottom(), &para.corners[SpatialEffectPara::RIGHT_BOTTOM_INDEX]);
}

/**
 * @tc.name: SpatialEffectParaEquality001
 * @tc.desc: Verify SpatialEffectPara operator== with equal values
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SpatialEffectDefTest, SpatialEffectParaEquality001, TestSize.Level1)
{
    SpatialEffectPara para1;
    para1.LeftTop() = {1.0f, 2.0f, 3.0f};
    para1.RightTop() = {4.0f, 5.0f, 6.0f};
    para1.LeftBottom() = {7.0f, 8.0f, 9.0f};
    para1.RightBottom() = {10.0f, 11.0f, 12.0f};
    para1.occlusionWeight = 0.5f;

    SpatialEffectPara para2;
    para2.LeftTop() = {1.0f, 2.0f, 3.0f};
    para2.RightTop() = {4.0f, 5.0f, 6.0f};
    para2.LeftBottom() = {7.0f, 8.0f, 9.0f};
    para2.RightBottom() = {10.0f, 11.0f, 12.0f};
    para2.occlusionWeight = 0.5f;

    EXPECT_TRUE(para1 == para2);
}

/**
 * @tc.name: SpatialEffectParaEquality002
 * @tc.desc: Verify SpatialEffectPara operator== with different leftTop
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SpatialEffectDefTest, SpatialEffectParaEquality002, TestSize.Level1)
{
    SpatialEffectPara para1;
    para1.LeftTop() = {1.0f, 2.0f, 3.0f};
    SpatialEffectPara para2;
    para2.LeftTop() = {9.0f, 8.0f, 7.0f};
    EXPECT_FALSE(para1 == para2);
}

/**
 * @tc.name: SpatialEffectParaEquality003
 * @tc.desc: Verify SpatialEffectPara operator== with different occlusionWeight
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SpatialEffectDefTest, SpatialEffectParaEquality003, TestSize.Level1)
{
    SpatialEffectPara para1;
    para1.occlusionWeight = 0.1f;
    SpatialEffectPara para2;
    para2.occlusionWeight = 0.9f;
    EXPECT_FALSE(para1 == para2);
}

/**
 * @tc.name: SpatialEffectParaAssignment001
 * @tc.desc: Verify SpatialEffectPara operator= works correctly
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SpatialEffectDefTest, SpatialEffectParaAssignment001, TestSize.Level1)
{
    SpatialEffectPara para1;
    para1.LeftTop() = {1.0f, 2.0f, 3.0f};
    para1.RightTop() = {4.0f, 5.0f, 6.0f};
    para1.LeftBottom() = {7.0f, 8.0f, 9.0f};
    para1.RightBottom() = {10.0f, 11.0f, 12.0f};
    para1.occlusionWeight = 0.5f;

    SpatialEffectPara para2;
    para2 = para1;

    EXPECT_FLOAT_EQ(para2.LeftTop().x_, 1.0f);
    EXPECT_FLOAT_EQ(para2.LeftTop().y_, 2.0f);
    EXPECT_FLOAT_EQ(para2.LeftTop().z_, 3.0f);
    EXPECT_FLOAT_EQ(para2.RightTop().x_, 4.0f);
    EXPECT_FLOAT_EQ(para2.LeftBottom().z_, 9.0f);
    EXPECT_FLOAT_EQ(para2.RightBottom().x_, 10.0f);
    EXPECT_FLOAT_EQ(para2.occlusionWeight, 0.5f);
}

// ==================== SpatialEffectVariantPara tests ====================

/**
 * @tc.name: SpatialEffectVariantParaDefaultConstructor001
 * @tc.desc: Verify SpatialEffectVariantPara default constructor
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SpatialEffectDefTest, SpatialEffectVariantParaDefaultConstructor001, TestSize.Level1)
{
    SpatialEffectVariantPara para;
    EXPECT_FALSE(para.PerspectiveEnabled());
    EXPECT_FLOAT_EQ(para.occlusionWeight, 0.0f);
    EXPECT_EQ(para.spatialEffectMode, SpatialEffectMode::WORLD_XYZ_MODE);
}

/**
 * @tc.name: SpatialEffectVariantParaDepthEffectConstructor001
 * @tc.desc: Verify SpatialEffectVariantPara constructor from DepthEffectPara
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SpatialEffectDefTest, SpatialEffectVariantParaDepthEffectConstructor001, TestSize.Level1)
{
    DepthEffectPara depthPara;
    depthPara.depth = 0.8f;
    depthPara.occlusionWeight = 0.3f;

    SpatialEffectVariantPara para(depthPara);

    EXPECT_FALSE(para.PerspectiveEnabled());
    EXPECT_FLOAT_EQ(para.occlusionWeight, 0.3f);
    float depthValue = std::get<float>(para.position);
    EXPECT_FLOAT_EQ(depthValue, 0.8f);
}

/**
 * @tc.name: SpatialEffectVariantParaSpatialEffectConstructor001
 * @tc.desc: Verify SpatialEffectVariantPara constructor from SpatialEffectPara
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SpatialEffectDefTest, SpatialEffectVariantParaSpatialEffectConstructor001, TestSize.Level1)
{
    SpatialEffectPara spatialPara;
    spatialPara.LeftTop() = {1.0f, 2.0f, 3.0f};
    spatialPara.RightTop() = {4.0f, 5.0f, 6.0f};
    spatialPara.LeftBottom() = {7.0f, 8.0f, 9.0f};
    spatialPara.RightBottom() = {10.0f, 11.0f, 12.0f};
    spatialPara.occlusionWeight = 0.7f;
    spatialPara.spatialEffectMode = SpatialEffectMode::NDC_XY_WORLD_Z_MODE;

    SpatialEffectVariantPara para(spatialPara);

    EXPECT_TRUE(para.PerspectiveEnabled());
    EXPECT_FLOAT_EQ(para.occlusionWeight, 0.7f);
    EXPECT_EQ(para.spatialEffectMode, SpatialEffectMode::NDC_XY_WORLD_Z_MODE);
    auto corners = std::get<SpatialEffectPara::CornerPositions>(para.position);
    EXPECT_FLOAT_EQ(corners[0].x_, 1.0f);
    EXPECT_FLOAT_EQ(corners[1].y_, 5.0f);
    EXPECT_FLOAT_EQ(corners[2].z_, 9.0f);
    EXPECT_FLOAT_EQ(corners[3].x_, 10.0f);
}

/**
 * @tc.name: SpatialEffectVariantParaEquality001
 * @tc.desc: Verify SpatialEffectVariantPara operator== with position holds float
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SpatialEffectDefTest, SpatialEffectVariantParaEquality001, TestSize.Level1)
{
    SpatialEffectVariantPara para1;
    para1.position = 1.0f;
    para1.occlusionWeight = 0.5f;

    SpatialEffectVariantPara para2;
    para2.position = 1.0f;
    para2.occlusionWeight = 0.5f;

    EXPECT_TRUE(para1 == para2);

    para2.position = 2.0f;
    EXPECT_FALSE(para1 == para2);
}

/**
 * @tc.name: SpatialEffectVariantParaEquality002
 * @tc.desc: Verify SpatialEffectVariantPara operator== with position holds CornerPositions
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SpatialEffectDefTest, SpatialEffectVariantParaEquality002, TestSize.Level1)
{
    SpatialEffectPara::CornerPositions corners = {Vector3f(1.0f, 2.0f, 3.0f), Vector3f(4.0f, 5.0f, 6.0f),
        Vector3f(7.0f, 8.0f, 9.0f), Vector3f(10.0f, 11.0f, 12.0f)};

    SpatialEffectVariantPara para1;
    para1.position = corners;
    para1.occlusionWeight = 0.5f;

    SpatialEffectVariantPara para2;
    para2.position = corners;
    para2.occlusionWeight = 0.5f;

    EXPECT_TRUE(para1 == para2);

    para2.occlusionWeight = 0.6f;
    EXPECT_FALSE(para1 == para2);
    para2.occlusionWeight = 0.5f;

    std::get<SpatialEffectPara::CornerPositions>(para1.position)[0].x_ = 0.0f;
    EXPECT_FALSE(para1 == para2);
}

/**
 * @tc.name: SpatialEffectVariantParaEquality003
 * @tc.desc: Verify SpatialEffectVariantPara operator== with position holds different types
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SpatialEffectDefTest, SpatialEffectVariantParaEquality003, TestSize.Level1)
{
    SpatialEffectPara::CornerPositions corners = {Vector3f(1.0f, 2.0f, 3.0f), Vector3f(4.0f, 5.0f, 6.0f),
        Vector3f(7.0f, 8.0f, 9.0f), Vector3f(10.0f, 11.0f, 12.0f)};

    SpatialEffectVariantPara para1;
    para1.position = 1.0f;
    para1.occlusionWeight = 0.5f;

    SpatialEffectVariantPara para2;
    para2.position = corners;
    para2.occlusionWeight = 0.5f;

    EXPECT_FALSE(para1 == para2);

    para1.position = corners;
    para2.position = 1.0f;
    EXPECT_FALSE(para1 == para2);
}

/**
 * @tc.name: SpatialEffectVariantParaDepthTolerance
 * @tc.desc: Compare depth with float tolerance and ignore the perspective mode for depth values.
 * @tc.type: FUNC
 */
HWTEST_F(SpatialEffectDefTest, SpatialEffectVariantParaDepthTolerance, TestSize.Level1)
{
    constexpr float epsilon = std::numeric_limits<float>::epsilon();
    SpatialEffectVariantPara lhs;
    SpatialEffectVariantPara rhs;
    rhs.spatialEffectMode = SpatialEffectMode::NDC_XY_WORLD_Z_MODE;
    EXPECT_EQ(lhs, rhs);
    rhs.position = epsilon;
    EXPECT_EQ(lhs, rhs);
    rhs.position = epsilon + epsilon;
    EXPECT_FALSE(lhs == rhs);
    rhs.position = 0.0f;
    rhs.occlusionWeight = 1.0f;
    EXPECT_FALSE(lhs == rhs);
}

/**
 * @tc.name: SpatialEffectVariantParaCornerMode
 * @tc.desc: Compare mode for identical corners and preserve vector component tolerance.
 * @tc.type: FUNC
 */
HWTEST_F(SpatialEffectDefTest, SpatialEffectVariantParaCornerMode, TestSize.Level1)
{
    constexpr float epsilon = std::numeric_limits<float>::epsilon();
    SpatialEffectPara para;
    SpatialEffectVariantPara lhs(para);
    SpatialEffectVariantPara depth;
    EXPECT_FALSE(lhs == depth);
    EXPECT_FALSE(depth == lhs);

    para.spatialEffectMode = SpatialEffectMode::NDC_XY_WORLD_Z_MODE;
    SpatialEffectVariantPara rhs(para);
    EXPECT_FALSE(lhs == rhs);
    lhs.spatialEffectMode = rhs.spatialEffectMode;
    auto& corners = std::get<SpatialEffectPara::CornerPositions>(rhs.position);
    corners[SpatialEffectPara::RIGHT_BOTTOM_INDEX] = Vector3f(0.0f, 0.0f, epsilon);
    EXPECT_EQ(lhs, rhs);
    corners[SpatialEffectPara::RIGHT_BOTTOM_INDEX] = Vector3f(0.0f, 0.0f, epsilon + epsilon);
    EXPECT_FALSE(lhs == rhs);
}

/**
 * @tc.name: SpatialEffectVariantParaPerspectiveEnabled001
 * @tc.desc: Verify PerspectiveEnabled returns false for float position
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SpatialEffectDefTest, SpatialEffectVariantParaPerspectiveEnabled001, TestSize.Level1)
{
    SpatialEffectVariantPara para;
    para.position = 0.5f;
    para.occlusionWeight = 0.2f;

    EXPECT_FALSE(para.PerspectiveEnabled());
}

/**
 * @tc.name: SpatialEffectVariantParaPerspectiveEnabled002
 * @tc.desc: Verify PerspectiveEnabled returns true for CornerPositions
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(SpatialEffectDefTest, SpatialEffectVariantParaPerspectiveEnabled002, TestSize.Level1)
{
    SpatialEffectVariantPara para;
    SpatialEffectPara::CornerPositions corners = {Vector3f(1.0f, 2.0f, 3.0f), Vector3f(4.0f, 5.0f, 6.0f),
        Vector3f(7.0f, 8.0f, 9.0f), Vector3f(10.0f, 11.0f, 12.0f)};
    para.position = corners;
    para.occlusionWeight = 0.4f;

    EXPECT_TRUE(para.PerspectiveEnabled());
}
} // namespace OHOS::Rosen
