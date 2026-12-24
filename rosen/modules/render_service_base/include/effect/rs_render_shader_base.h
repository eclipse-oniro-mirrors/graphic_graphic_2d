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

#ifndef RENDER_SERVICE_BASE_EFFECT_RS_RENDER_SHADER_BASE_H
#define RENDER_SERVICE_BASE_EFFECT_RS_RENDER_SHADER_BASE_H

#include <memory>

#include "effect/rs_frame_cache_level.h"
#include "effect/rs_render_effect_template.h"
#include "effect/rs_render_property_tag.h"
#include "effect/rs_render_shader_traits.h"

namespace OHOS {
namespace Rosen {

namespace Drawing {
    class GEVisualEffectContainer;
    class GEVisualEffect;
    class GEShader;
} // namespace Drawing

class RSB_EXPORT RSNGRenderShaderBase : public RSNGRenderEffectBase<RSNGRenderShaderBase> {
public:
    ~RSNGRenderShaderBase() override = default;

    static std::shared_ptr<RSNGRenderShaderBase> Create(RSNGEffectType type);
    virtual void GenerateGEVisualEffect() {}

    virtual void AppendToGEContainer(std::shared_ptr<Drawing::GEVisualEffectContainer>& ge) {};

    // Applies the chain's cache config to the container's store and returns a snapshot
    // (fps + store keys) for the per-frame interval refresh; null when the chain has
    // no cache.
    std::unique_ptr<RSShaderCacheConfig> ApplyCacheConfigToGEContainer(
        std::shared_ptr<Drawing::GEVisualEffectContainer>& ge) const;

    // Per-frame: re-derives the skip frame counts against the realtime vsync rate.
    // Only touches intervals; never invalidates cached images. Null config is a no-op.
    static void RefreshCacheSkipInterval(const RSShaderCacheConfig* config,
        const std::shared_ptr<Drawing::GEVisualEffectContainer>& ge);

    [[nodiscard]] static bool Unmarshalling(Parcel& parcel, std::shared_ptr<RSNGRenderShaderBase>& val);

    void SetCachePolicy(RSFrameCacheLevel level, const RSFrameSkipPolicy& skipPolicy)
    {
        cacheLevel_ = level;
        skipPolicy_ = skipPolicy;
    }

    RSFrameCacheLevel GetFrameCacheLevel() const { return cacheLevel_; }

    const RSFrameSkipPolicy& GetFrameSkipPolicy() const { return skipPolicy_; }

    // Shader-specific trailer: cache policy
    uint32_t GetTrailerFlags() const override
    {
        return cacheLevel_ != RSFrameCacheLevel::NONE ? TRAILER_FLAG_CACHE_POLICY : 0;
    }

    bool OnMarshalTrailerData(Parcel& parcel, uint32_t flags) const override
    {
        if (flags & TRAILER_FLAG_CACHE_POLICY) {
            return OnMarshalCachePolicy(parcel);
        }
        return true;
    }

    [[nodiscard]] bool OnUnmarshalTrailerData(Parcel& parcel, uint32_t flags) override
    {
        if (flags & TRAILER_FLAG_CACHE_POLICY) {
            return OnUnmarshalCachePolicy(parcel);
        }
        return true;
    }

    virtual bool IsParamsValid() const { return true; }

private:
    bool OnMarshalCachePolicy(Parcel& parcel) const
    {
        if (!RSMarshallingHelper::Marshalling(parcel, static_cast<int32_t>(cacheLevel_))) {
            return false;
        }
        if (!RSMarshallingHelper::Marshalling(parcel, static_cast<int32_t>(skipPolicy_.mode))) {
            return false;
        }
        return RSMarshallingHelper::Marshalling(parcel, skipPolicy_.targetRate);
    }

    [[nodiscard]] bool OnUnmarshalCachePolicy(Parcel& parcel)
    {
        int32_t cacheLevelInt = 0;
        int32_t skipModeInt = 0;
        int32_t targetRate = 0;
        if (!RSMarshallingHelper::Unmarshalling(parcel, cacheLevelInt)) {
            return false;
        }
        if (!RSMarshallingHelper::Unmarshalling(parcel, skipModeInt)) {
            return false;
        }
        if (!RSMarshallingHelper::Unmarshalling(parcel, targetRate)) {
            return false;
        }
        constexpr int32_t CACHE_LEVEL_MAX = static_cast<int32_t>(RSFrameCacheLevel::CONTAINER);
        constexpr int32_t SKIP_MODE_MAX = static_cast<int32_t>(RSFrameSkipMode::FIXED_RATE);
        if (cacheLevelInt < 0 || cacheLevelInt > CACHE_LEVEL_MAX) {
            cacheLevelInt = static_cast<int32_t>(RSFrameCacheLevel::NONE);
        }
        if (skipModeInt < 0 || skipModeInt > SKIP_MODE_MAX) {
            skipModeInt = static_cast<int32_t>(RSFrameSkipMode::NONE);
        }
        cacheLevel_ = static_cast<RSFrameCacheLevel>(cacheLevelInt);
        skipPolicy_ = { static_cast<RSFrameSkipMode>(skipModeInt), targetRate };
        return true;
    }

protected:
    virtual bool OnIsParamsValid() const { return true; }
    RSFrameCacheLevel cacheLevel_ = RSFrameCacheLevel::NONE;
    RSFrameSkipPolicy skipPolicy_ {};

private:
    friend class RSNGRenderShaderHelper;
};

template<RSNGEffectType Type, typename... PropertyTags>
class RSNGRenderShaderTemplate : public RSNGRenderEffectTemplate<RSNGRenderShaderBase, Type, PropertyTags...> {
public:
    using EffectTemplateBase = RSNGRenderEffectTemplate<RSNGRenderShaderBase, Type, PropertyTags...>;

    RSNGRenderShaderTemplate() : EffectTemplateBase() {}
    ~RSNGRenderShaderTemplate() override = default;
    RSNGRenderShaderTemplate(const std::tuple<PropertyTags...>& properties) noexcept
        : EffectTemplateBase(properties) {}

    void AppendToGEContainer(std::shared_ptr<Drawing::GEVisualEffectContainer>& ge) override
    {
        if (ge == nullptr) {
            return;
        }
        auto isValid = OnIsParamsValid();
        RS_OPTIONAL_TRACE_FMT("RSRenderShader, Type: %s isvalid: %d, paramStr: %s",
            RSNGRenderEffectHelper::GetEffectTypeString(Type).c_str(),
            static_cast<int>(isValid),
            EffectTemplateBase::DumpProperties().c_str());
        if (isValid) {
            auto geShader = RSNGRenderEffectHelper::CreateGEVisualEffect(Type);
            std::apply([&geShader](const auto&... propTag) {
                (RSNGRenderEffectHelper::UpdateVisualEffectParam<std::decay_t<decltype(propTag)>>(geShader, propTag),
                    ...);
                },
                EffectTemplateBase::properties_);
            RSNGRenderEffectHelper::AppendToGEContainer(ge, geShader);
        }
        if (EffectTemplateBase::nextEffect_) {
            EffectTemplateBase::nextEffect_->AppendToGEContainer(ge);
        }
    }

    bool IsParamsValid() const override
    {
        bool isValid = OnIsParamsValid();
        if (EffectTemplateBase::nextEffect_) {
            isValid |= EffectTemplateBase::nextEffect_->IsParamsValid(); // Any valid one will proceed to rendering
        }
        return isValid;
    }

protected:
    bool OnIsParamsValid() const override
    {
        return RSNGRenderShaderTraits<Type>::IsParamsValid(this->shared_from_this());
    }
    virtual void OnGenerateGEVisualEffect(std::shared_ptr<Drawing::GEVisualEffect>) {}

private:
    template<RSNGEffectType friendType> friend class RSNGRenderShaderTraits;
};

class RSNGRenderShaderHelper {
public:
    static bool CheckEnableEDR(std::shared_ptr<RSNGRenderShaderBase>& shader);

    static void SetRotationAngle(const std::shared_ptr<RSNGRenderShaderBase>& shader,
        const Vector3f& rotationAngle);

    static void SetCornerRadius(const std::shared_ptr<RSNGRenderShaderBase>& shader,
        float cornerRadius);
    
    static void SetSDFShape(const std::shared_ptr<RSNGRenderShaderBase>& shader,
        const std::shared_ptr<RSNGRenderShapeBase>& sdfShape);

    static std::shared_ptr<RSPaintFilterCanvas::CachedEffectData> GetCachedBlurImage(Drawing::Canvas* canvas);

    static RectF CalcRect(const std::shared_ptr<RSNGRenderShaderBase>& shader, const RectF& bound);
};

#define ADD_PROPERTY_TAG(Effect, Prop) Effect##Prop##RenderTag
#define DECLARE_SHADER(ShaderName, ShaderType, ...) \
    using RSNGRender##ShaderName = RSNGRenderShaderTemplate<RSNGEffectType::ShaderType, __VA_ARGS__>

#include "effect/rs_render_shader_def.in"

#undef ADD_PROPERTY_TAG
#undef DECLARE_SHADER

} // namespace Rosen
} // namespace OHOS

#endif // RENDER_SERVICE_BASE_RENDER_MASK_BASE_H
