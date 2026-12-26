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

#ifndef RENDER_SERVICE_BASE_PROPERTY_RS_SPATIAL_EFFECT_DEF_H
#define RENDER_SERVICE_BASE_PROPERTY_RS_SPATIAL_EFFECT_DEF_H

#include <array>
#include <variant>

#include "common/rs_vector2.h"
#include "common/rs_vector3.h"
#include "common/rs_vector4.h"

namespace OHOS {
namespace Rosen {

enum class DepthSpaceType : int16_t {
    DEPTH_SPACE_TYPE_MIN = 0,
    INSTANCE = 0,
    GLOBAL = 1,
    DEPTH_SPACE_TYPE_MAX = 1,
};

enum class SpatialEffectMode : int16_t {
    WORLD_XYZ_MODE = 0,
    NDC_XY_WORLD_Z_MODE = 1
};

struct DepthCameraPara {
    Vector3f position;
    Vector4f quaternion;
    float yFov = 0.f;
    float zNear = 0.1f;
    float zFar = 100.0f;
    Vector2f offset;

    bool operator==(const DepthCameraPara& other) const
    {
        return position == other.position && quaternion == other.quaternion && ROSEN_EQ(yFov, other.yFov) &&
            ROSEN_EQ(zNear, other.zNear) && ROSEN_EQ(zFar, other.zFar) && offset == other.offset;
    }
};

struct DepthLightPara {
    Vector3f direction;
    Vector3f color;
    float intensity = 0.f;

    bool operator==(const DepthLightPara& other) const
    {
        return direction == other.direction && color == other.color && ROSEN_EQ(intensity, other.intensity);
    }
};

struct DepthEffectPara {
    float depth = 0.0f;
    float occlusionWeight = 0.0f;

    bool operator==(const DepthEffectPara& other) const
    {
        return ROSEN_EQ(depth, other.depth) && ROSEN_EQ(occlusionWeight, other.occlusionWeight);
    }
};

struct SpatialEffectPara {
    static constexpr uint8_t LEFT_TOP_INDEX = 0;
    static constexpr uint8_t RIGHT_TOP_INDEX = 1;
    static constexpr uint8_t LEFT_BOTTOM_INDEX = 2;
    static constexpr uint8_t RIGHT_BOTTOM_INDEX = 3;
    static constexpr uint8_t CORNER_NUMBER = 4;

    using CornerPositions = std::array<Vector3f, CORNER_NUMBER>;

    CornerPositions corners = {};
    float occlusionWeight = 0.0f;
    CornerPositions xyzCorners = {};
    SpatialEffectMode spatialEffectMode = SpatialEffectMode::WORLD_XYZ_MODE;

    Vector3f& LeftTop()
    {
        return corners[LEFT_TOP_INDEX];
    }

    const Vector3f& LeftTop() const
    {
        return corners[LEFT_TOP_INDEX];
    }

    Vector3f& RightTop()
    {
        return corners[RIGHT_TOP_INDEX];
    }

    const Vector3f& RightTop() const
    {
        return corners[RIGHT_TOP_INDEX];
    }

    Vector3f& LeftBottom()
    {
        return corners[LEFT_BOTTOM_INDEX];
    }

    const Vector3f& LeftBottom() const
    {
        return corners[LEFT_BOTTOM_INDEX];
    }

    Vector3f& RightBottom()
    {
        return corners[RIGHT_BOTTOM_INDEX];
    }

    const Vector3f& RightBottom() const
    {
        return corners[RIGHT_BOTTOM_INDEX];
    }

    bool operator==(const SpatialEffectPara& other) const
    {
        return corners == other.corners && ROSEN_EQ(occlusionWeight, other.occlusionWeight) &&
            spatialEffectMode == other.spatialEffectMode;
    }
};

struct SpatialEffectVariantPara {
    std::variant<float, SpatialEffectPara::CornerPositions> position;
    float occlusionWeight = 0.0f;
    SpatialEffectMode spatialEffectMode = SpatialEffectMode::WORLD_XYZ_MODE;
    SpatialEffectPara::CornerPositions xyzCornerPoints = {};

    SpatialEffectVariantPara() = default;

    SpatialEffectVariantPara(const DepthEffectPara& depthEffectPara)
    {
        position = depthEffectPara.depth;
        occlusionWeight = depthEffectPara.occlusionWeight;
    }

    SpatialEffectVariantPara(const SpatialEffectPara& spatialEffectPara)
    {
        position = spatialEffectPara.corners;
        occlusionWeight = spatialEffectPara.occlusionWeight;
        spatialEffectMode = spatialEffectPara.spatialEffectMode;
        xyzCornerPoints = spatialEffectPara.xyzCorners;
    }

    bool operator==(const SpatialEffectVariantPara& other) const
    {
        if (!ROSEN_EQ(occlusionWeight, other.occlusionWeight) || position.index() != other.position.index()) {
            return false;
        }
        if (const auto* depth = std::get_if<float>(&position)) {
            return ROSEN_EQ(*depth, std::get<float>(other.position));
        }
        return spatialEffectMode == other.spatialEffectMode && position == other.position;
    }

    bool PerspectiveEnabled() const
    {
        return std::holds_alternative<SpatialEffectPara::CornerPositions>(position);
    }
};

} // namespace Rosen
} // namespace OHOS

#endif // RENDER_SERVICE_BASE_PROPERTY_RS_SPATIAL_EFFECT_DEF_H
