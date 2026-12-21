/*
 * Copyright (c) 2021 Huawei Device Co., Ltd.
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
#include <atomic>
#include <cstddef>
#include <cmath>
#include <limits>
#include <mutex>
#include <shared_mutex>
#include <unordered_map>
#include "filter_napi.h"
#include "effect_errors.h"
#include "effect_utils.h"
#include "js_native_api.h"
#include "js_native_api_types.h"
#include "node_api.h"
#include "pixel_map.h"
#include "effect_kit_napi_utils.h"
#include "napi/native_node_api.h"

namespace {
    constexpr uint32_t NUM_0 = 0;
    constexpr uint32_t NUM_1 = 1;
    constexpr uint32_t NUM_2 = 2;
    constexpr uint32_t NUM_3 = 3;
    constexpr uint32_t NUM_4 = 4;
    constexpr uint32_t FRACTION_STOPS_NUM_LIMIT = 12; // fraction stops limit num 12
    const std::map<std::string, OHOS::Rosen::Drawing::TileMode> STRING_TO_JS_MAP = {
        { "CLAMP", OHOS::Rosen::Drawing::TileMode::CLAMP },
        { "REPEAT", OHOS::Rosen::Drawing::TileMode::REPEAT },
        { "MIRROR", OHOS::Rosen::Drawing::TileMode::MIRROR },
        { "DECAL", OHOS::Rosen::Drawing::TileMode::DECAL },
    };
}

namespace OHOS {
namespace Rosen {
struct FilterAsyncContext {
    napi_env env = nullptr;
    napi_async_work work = nullptr;
    napi_deferred deferred = nullptr;
    napi_ref callback = nullptr;
    uint32_t status = SUCCESS;
    napi_value this_ = nullptr;

    // build error msg
    std::string errorMsg;

    // param
    FilterNapi* filterNapi = nullptr;
    bool forceCPU = true;
    uint32_t tagId = 0;
    std::string tagName;
    std::shared_ptr<Media::PixelMap> dstPixelMap_;
};

static std::shared_mutex filterNapiManagerMutex;
static std::unordered_map<FilterNapi*, std::atomic_bool> filterNapiManager;

static const std::string CLASS_NAME = "Filter";

void BuildMsgOnError(const std::unique_ptr<FilterAsyncContext>& ctx, bool assertion, const std::string& msg)
{
    if (!assertion) {
        EFFECT_LOG_E("%{public}s", msg.c_str());
        ctx->errorMsg = msg;
    }
}

static void FilterAsyncCommonComplete(napi_env env, const FilterAsyncContext* ctx, const napi_value& valueParam)
{
    EFFECT_NAPI_CHECK_RET_VOID_D(ctx != nullptr,
        EFFECT_LOG_E("FilterAsyncCommonComplete FilterAsyncContext is nullptr"));
    napi_value result[NUM_2] = {};
    napi_get_undefined(env, &result[NUM_0]);
    napi_get_undefined(env, &result[NUM_1]);

    if (ctx->status == SUCCESS) {
        result[0] = valueParam;
    } else if (!ctx->errorMsg.empty()) {
        napi_status status = napi_create_string_utf8(env, ctx->errorMsg.c_str(), NAPI_AUTO_LENGTH, &result[1]);
        if (status != napi_ok) {
            EFFECT_LOG_E("FilterAsyncCommonComplete failed to create error message");
            napi_create_string_utf8(env, "FilterNapi Internal Error", NAPI_AUTO_LENGTH, &result[NUM_1]);
        }
    } else {
        napi_create_string_utf8(env, "FilterNapi Internal Error", NAPI_AUTO_LENGTH, &result[NUM_1]);
    }

    if (ctx->deferred) {
        if (ctx->status == SUCCESS) {
            napi_resolve_deferred(env, ctx->deferred, result[NUM_0]);
        } else {
            napi_reject_deferred(env, ctx->deferred, result[NUM_1]);
        }
    } else {
        napi_value callback = nullptr;
        napi_get_reference_value(env, ctx->callback, &callback);
        napi_call_function(env, ctx->this_, callback, NUM_2, result, nullptr);
        napi_delete_reference(env, ctx->callback);
    }

    napi_delete_async_work(env, ctx->work);

    {
        std::unique_lock<std::shared_mutex> lock(filterNapiManagerMutex);
        auto manager = filterNapiManager.find(ctx->filterNapi);
        if (manager != filterNapiManager.end()) {
            if ((*manager).second.load()) {
                delete ctx->filterNapi;
            }
            filterNapiManager.erase(manager);
        }
    }

    delete ctx;
    ctx = nullptr;
}

FilterNapi::FilterNapi() : env_(nullptr), wrapper_(nullptr)
{
    EFFECT_LOG_D("FilterNapi");
}

FilterNapi::~FilterNapi()
{
    EFFECT_LOG_D("~FilterNapi");
    if (env_ != nullptr && wrapper_ != nullptr) {
        napi_delete_reference(env_, wrapper_);
    }
}

void FilterNapi::Destructor(napi_env env,
                            void* nativeObject,
                            void* finalize_hint)
{
    EFFECT_LOG_D("FilterNapi Destructor");
    FilterNapi* obj = static_cast<FilterNapi*>(nativeObject);
    EFFECT_NAPI_CHECK_RET_VOID_D(obj != nullptr, EFFECT_LOG_E("FilterNapi Destructor nativeObject is nullptr"));

    std::shared_lock<std::shared_mutex> lock(filterNapiManagerMutex);
    auto manager = filterNapiManager.find(obj);
    if (manager == filterNapiManager.end()) {
        delete obj;
        obj = nullptr;
    } else {
        (*manager).second.store(true);
    }
}

thread_local napi_ref FilterNapi::sConstructor_ = nullptr;

napi_value TileModeInit(napi_env env)
{
    EFFECT_NAPI_CHECK_RET_D(env != nullptr, nullptr, EFFECT_LOG_E("FilterNapi TileModeInit env is nullptr"));
    napi_value object = nullptr;
    napi_status status = napi_create_object(env, &object);
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok, nullptr, EFFECT_LOG_E("FilterNapi TileModeInit fail to get object"));

    for (auto& [tileModeName, tileMode] : STRING_TO_JS_MAP) {
        napi_value value = nullptr;
        status = napi_create_int32(env, static_cast<int32_t>(tileMode), &value);
        EFFECT_NAPI_CHECK_RET_D(status == napi_ok, nullptr,
            EFFECT_LOG_E("FilterNapi TileModeInit fail to create int32"));
        status = napi_set_named_property(env, object, tileModeName.c_str(), value);
        EFFECT_NAPI_CHECK_RET_D(status == napi_ok, nullptr,
            EFFECT_LOG_E("FilterNapi TileModeInit fail to set tileModeName"));
    }
    return object;
}

napi_value FilterNapi::Init(napi_env env, napi_value exports)
{
    napi_status status;
    napi_property_descriptor properties[] = {
        DECLARE_NAPI_FUNCTION("blur", Blur),
        DECLARE_NAPI_FUNCTION("ellipticalGradientBlur", EllipticalGradientBlur),
        DECLARE_NAPI_FUNCTION("brightness", Brightness),
        DECLARE_NAPI_FUNCTION("grayscale", Grayscale),
        DECLARE_NAPI_FUNCTION("invert", Invert),
        DECLARE_NAPI_FUNCTION("setColorMatrix", SetColorMatrix),
        DECLARE_NAPI_FUNCTION("outline", Outline),
        DECLARE_NAPI_FUNCTION("halftone", Halftone),
        DECLARE_NAPI_FUNCTION("setGpuResourceTag", SetGpuResourceTag),
        DECLARE_NAPI_FUNCTION("getGpuMemoryStatistics", GetGpuMemoryStatistics),
        DECLARE_NAPI_FUNCTION("emboss", Emboss),
        DECLARE_NAPI_FUNCTION("iridescence", Iridescence),
        DECLARE_NAPI_FUNCTION("releaseGpuContext", ReleaseGpuContext),
        DECLARE_NAPI_FUNCTION("getPixelMap", GetPixelMap),
        DECLARE_NAPI_FUNCTION("getPixelMapAsync", GetPixelMapAsync),
        DECLARE_NAPI_FUNCTION("getEffectPixelMap", GetPixelMapAsync),
        DECLARE_NAPI_FUNCTION("getEffectPixelMapSync", GetPixelMap),
        DECLARE_NAPI_FUNCTION("getEffectPixelMapHighPriority", GetPixelMapAsyncHighPriority),
    };
    napi_property_descriptor static_prop[] = {
        DECLARE_NAPI_STATIC_FUNCTION("createEffect", CreateEffect),
    };
    napi_value constructor = nullptr;
    status = napi_define_class(
        env, CLASS_NAME.c_str(), NAPI_AUTO_LENGTH, Constructor, nullptr,
        sizeof(properties) / sizeof(properties[0]), properties, &constructor);
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok, nullptr, EFFECT_LOG_E("FilterNapi Init define class fail"));

    status = napi_create_reference(env, constructor, 1, &sConstructor_);
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok, nullptr, EFFECT_LOG_E("FilterNapi Init create reference fail"));

    napi_value global = nullptr;
    status = napi_get_global(env, &global);
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok, nullptr, EFFECT_LOG_E("FilterNapi Init get global fail"));

    status = napi_set_named_property(env, global, CLASS_NAME.c_str(), constructor);
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok, nullptr, EFFECT_LOG_E("FilterNapi Init set global named property fail"));

    status = napi_set_named_property(env, exports, CLASS_NAME.c_str(), constructor);
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok, nullptr, EFFECT_LOG_E("FilterNapi Init set named property fail"));

    status = napi_define_properties(env, exports, EFFECT_ARRAY_SIZE(static_prop), static_prop);
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok, nullptr, EFFECT_LOG_E("FilterNapi Init define properties fail"));

    auto tileModeFormat = TileModeInit(env);
    status = napi_set_named_property(env, exports, "TileMode", tileModeFormat);
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok, nullptr, EFFECT_LOG_E("FilterNapi Init set TileMode fail"));
    return exports;
}

napi_value FilterNapi::CreateEffect(napi_env env, napi_callback_info info)
{
    const size_t requireArgc = NUM_1;
    size_t realArgc = NUM_1;
    napi_status status;
    napi_value thisValue = nullptr;
    napi_value argv[requireArgc] = {nullptr};
    EFFECT_JS_ARGS(env, info, status, realArgc, argv, thisValue);
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok && realArgc == requireArgc, nullptr,
        EFFECT_LOG_E("FilterNapi CreateEffect parsing input fail"));

    napi_valuetype valueType;
    napi_value instance = nullptr;
    valueType = EffectKitNapiUtils::GetInstance().GetType(env, argv[0]);
    if (valueType == napi_object) {
        napi_value cons = nullptr;
        status = napi_get_reference_value(env, sConstructor_, &cons);
        EFFECT_NAPI_CHECK_RET_D(status == napi_ok, nullptr,
            EFFECT_LOG_E("FilterNapi CreateEffect napi_get_reference_value fail"));
        status = napi_new_instance(env, cons, requireArgc, argv, &instance);
        EFFECT_NAPI_CHECK_RET_D(status == napi_ok, nullptr,
            EFFECT_LOG_E("FilterNapi CreateEffect napi_new_instance fail"));
    }
    return instance;
}

napi_value FilterNapi::Constructor(napi_env env, napi_callback_info info)
{
    const size_t requireArgc = NUM_1;
    size_t realArgc = NUM_1;
    napi_value argv[NUM_1];
    napi_value _this;
    napi_status status;
    EFFECT_JS_ARGS(env, info, status, realArgc, argv, _this);
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok && realArgc == requireArgc, nullptr,
        EFFECT_LOG_E("FilterNapi Constructor parsing input fail"));

    FilterNapi* filterNapi = new(std::nothrow) FilterNapi();
    EFFECT_NAPI_CHECK_RET_D(filterNapi != nullptr, nullptr,
        EFFECT_LOG_E("FilterNapi Constructor filterNapi is nullptr"));
    filterNapi->env_ = env;

    napi_valuetype valueType = napi_undefined;
    valueType = EffectKitNapiUtils::GetInstance().GetType(env, argv[NUM_0]);

    EFFECT_NAPI_CHECK_RET_DELETE_POINTER(valueType == napi_object, nullptr, filterNapi,
        EFFECT_LOG_E("FilterNapi Constructor parse input PixelMapNapi fail, the type is napi_undefined"));
    
    Media::PixelMapNapi* tempPixelMap = nullptr;
    status = napi_unwrap(env, argv[NUM_0], reinterpret_cast<void**>(&tempPixelMap));
    EFFECT_NAPI_CHECK_RET_DELETE_POINTER(status == napi_ok && tempPixelMap != nullptr, nullptr, filterNapi,
        EFFECT_LOG_E("FilterNapi Constructor parse input PixelMapNapi fail, the PixelMap is nullptr"));
    std::shared_ptr<Media::PixelMap> sharPixelPoint = tempPixelMap->GetPixelNapiInner();
    EFFECT_NAPI_CHECK_RET_DELETE_POINTER(sharPixelPoint != nullptr, nullptr, filterNapi,
        EFFECT_LOG_E("FilterNapi Constructor fail, the srcPixelMap is nullptr"));
    filterNapi->srcPixelMap_ = sharPixelPoint;

    size_t capacity = sharPixelPoint->GetCapacity();
    EFFECT_NAPI_CHECK_RET_DELETE_POINTER(capacity <= (SIZE_MAX - sizeof(FilterNapi)) / 2, // 2 : src + dst PixelMap
        nullptr, filterNapi, EFFECT_LOG_E("FilterNapi Constructor filterSize overflow"));
    size_t filterSize = sizeof(FilterNapi) + capacity * 2; // 2: srcPixelMap + dstPixelMap
    status = napi_wrap_enhance_s(env, _this, filterNapi, FilterNapi::Destructor, true, nullptr,
        filterSize, &FilterNapi::NAPI_TYPE_TAG, nullptr);
    EFFECT_NAPI_CHECK_RET_DELETE_POINTER(status == napi_ok, nullptr, filterNapi,
        EFFECT_LOG_E("FilterNapi Constructor wrap fail"));

    return _this;
}

napi_value FilterNapi::CreateEffectFromPtr(napi_env env, std::shared_ptr<Media::PixelMap> pixelMap)
{
    napi_value objValue = nullptr;
    napi_status status = napi_create_object(env, &objValue);
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok && objValue != nullptr, nullptr,
        EFFECT_LOG_E("FilterNapi CreateEffectFromPtr create object fail"));

    FilterNapi* filterNapi = new (std::nothrow) FilterNapi();
    if (filterNapi == nullptr) {
        return nullptr;
    }
    filterNapi->env_ = env;
    filterNapi->srcPixelMap_  = pixelMap;
    status = napi_wrap_s(env, objValue, filterNapi, FilterNapi::Destructor, nullptr,
        &FilterNapi::NAPI_TYPE_TAG, nullptr);
    EFFECT_NAPI_CHECK_RET_DELETE_POINTER(status == napi_ok, nullptr, filterNapi,
        EFFECT_LOG_E("FilterNapi CreateEffectFromPtr wrap fail"));

    return objValue;
}

DrawingError FilterNapi::Render(bool forceCPU)
{
    uint32_t tagId = 0;
    std::string tagName;
    {
        std::lock_guard<std::mutex> lock(tagStatsMutex_);
        tagId = customTagId_;
        tagName = customTagName_;
    }
    return Render(forceCPU, tagId, tagName);
}

DrawingError FilterNapi::Render(bool forceCPU, uint32_t tagId, const std::string& tagName)
{
    EffectImageRender imageRender;
    // Async caller holds getPixelMapAsyncExecuteMutex_; lock order executeMutex_ -> effectFilterMutex_.
    // Snapshot under the lock, render without it: concurrent AddEffectFilter is never blocked by the
    // render itself, and the in-flight render keeps the filter list as of its start.
    std::vector<std::shared_ptr<EffectImageFilter>> effectFilters;
    {
        std::lock_guard<std::mutex> lock(effectFilterMutex_);
        effectFilters = effectFilters_;
    }
    std::string effectiveTagName = tagName;
    if (effectiveTagName.empty()) {
        effectiveTagName = GetDefaultTagName();
    }
    std::string gpuMemoryStatistics;
    auto error = imageRender.Render(srcPixelMap_, effectFilters, forceCPU, dstPixelMap_,
        tagId, effectiveTagName, &gpuMemoryStatistics);
    {
        std::lock_guard<std::mutex> lock(tagStatsMutex_);
        gpuMemoryStatistics_ = std::move(gpuMemoryStatistics);
    }
    return error;
}

void FilterNapi::AddEffectFilter(std::shared_ptr<EffectImageFilter> filter, const std::string& filterType)
{
    // Short critical section only: the async render thread takes this mutex to copy a snapshot before
    // rendering, so adding a filter never waits for an in-flight render to finish.
    std::lock_guard<std::mutex> lock(effectFilterMutex_);
    effectFilters_.emplace_back(filter);
    if (std::find(filterTypeNames_.begin(), filterTypeNames_.end(), filterType) == filterTypeNames_.end()) {
        filterTypeNames_.emplace_back(filterType);
    }
}

std::string FilterNapi::GetDefaultTagName() const
{
    std::lock_guard<std::mutex> lock(effectFilterMutex_);
    std::string name;
    for (const auto& filterType : filterTypeNames_) {
        if (!name.empty()) {
            name += "+";
        }
        name += filterType;
    }
    return name;
}

std::shared_ptr<Media::PixelMap> FilterNapi::GetDstPixelMap()
{
    return dstPixelMap_;
}

std::shared_ptr<Media::PixelMap>  FilterNapi::GetSrcPixelMap()
{
    return srcPixelMap_;
}

napi_value FilterNapi::GetPixelMap(napi_env env, napi_callback_info info)
{
    size_t argc = NUM_1;
    napi_value argv[NUM_1];
    napi_value _this;
    napi_status status;
    EFFECT_JS_ARGS(env, info, status, argc, argv, _this);
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok, nullptr,
        EFFECT_LOG_E("FilterNapi GetPixelMap parsing input fail"));

    bool forceCPU = false;
    if (argc >= NUM_1 && EffectKitNapiUtils::GetInstance().GetType(env, argv[NUM_0]) == napi_boolean) {
        if (napi_get_value_bool(env, argv[NUM_0], &forceCPU) != napi_ok) {
            EFFECT_LOG_I("FilterNapi parsing forceCPU fail");
        }
    }
    FilterNapi* thisFilter = nullptr;
    status = napi_unwrap_s(env, _this, &FilterNapi::NAPI_TYPE_TAG, reinterpret_cast<void**>(&thisFilter));
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok && thisFilter != nullptr, nullptr,
        EFFECT_LOG_E("FilterNapi GetPixelMap CreatPixelMap fail"));
    auto renderRet = thisFilter->Render(forceCPU);
    EFFECT_NAPI_CHECK_RET_D(renderRet == DrawingError::ERR_OK, nullptr,
        EFFECT_LOG_E("FilterNapi GetPixelMap Render fail"));
    return Media::PixelMapNapi::CreatePixelMap(env, thisFilter->GetDstPixelMap());
}

void FilterNapi::GetPixelMapAsyncComplete(napi_env env, napi_status status, void* data)
{
    auto ctx = static_cast<FilterAsyncContext*>(data);
    EFFECT_NAPI_CHECK_RET_VOID_D(ctx != nullptr, EFFECT_LOG_E("FilterNapi GetPixelMapAsyncComplete empty context"));

    napi_value value = nullptr;
    if (ctx->dstPixelMap_ == nullptr) {
        ctx->status = ERROR;
        ctx->errorMsg = "FilterNapi dst pixel map is null";
    } else {
        std::lock_guard<std::mutex> lock(ctx->filterNapi->getPixelMapAsyncCompleteMutex_);
        value = Media::PixelMapNapi::CreatePixelMap(env, ctx->dstPixelMap_);
    }
    FilterAsyncCommonComplete(env, ctx, value);
}

void FilterNapi::GetPixelMapAsyncExecute(napi_env env, void* data)
{
    auto ctx = static_cast<FilterAsyncContext*>(data);
    EFFECT_NAPI_CHECK_RET_VOID_D(ctx != nullptr, EFFECT_LOG_E("FilterNapi GetPixelMapAsyncExecute empty context"));

    bool managerFlag = false;
    {
        std::shared_lock<std::shared_mutex> lock(filterNapiManagerMutex);
        auto manager = filterNapiManager.find(ctx->filterNapi);
        if (manager == filterNapiManager.end()) {
            ctx->status = ERROR;
            return;
        }
        managerFlag = (*manager).second.load();
    }

    if (!managerFlag) {
        std::lock_guard<std::mutex> lock2(ctx->filterNapi->getPixelMapAsyncExecuteMutex_);
        if (ctx->filterNapi->Render(ctx->forceCPU, ctx->tagId, ctx->tagName) != DrawingError::ERR_OK) {
            ctx->status = ERROR;
            return;
        }
        ctx->dstPixelMap_ = ctx->filterNapi->GetDstPixelMap();
    }
}

static void GetPixelMapAsyncErrorComplete(napi_env env, napi_status status, void* data)
{
    auto ctx = static_cast<FilterAsyncContext*>(data);
    EFFECT_NAPI_CHECK_RET_VOID_D(ctx != nullptr,
        EFFECT_LOG_E("FilterNapi GetPixelMapAsyncErrorComplete empty context"));

    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    ctx->status = ERROR;
    FilterAsyncCommonComplete(env, ctx, result);
}

napi_value FilterNapi::GetPixelMapAsyncCommon(napi_env env, napi_callback_info info, bool isHighPriority)
{
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    size_t argc = 1;
    napi_value argv[1];
    napi_status status;
    std::unique_ptr<FilterAsyncContext> ctx = std::make_unique<FilterAsyncContext>();
    EFFECT_JS_ARGS(env, info, status, argc, argv, ctx->this_);
    BuildMsgOnError(ctx, status == napi_ok, "FilterNapi GetPixelMapAsync parsing input fail");
    NAPI_CALL(env, napi_unwrap_s(env, ctx->this_, &FilterNapi::NAPI_TYPE_TAG,
        reinterpret_cast<void**>(&(ctx->filterNapi))));
    BuildMsgOnError(ctx, (ctx->filterNapi != nullptr), "FilterNapi GetPixelMapAsync filter is nullptr");
    if (argc >= NUM_1) {
        if (EffectKitNapiUtils::GetInstance().GetType(env, argv[0]) == napi_boolean) {
            EFFECT_NAPI_CHECK_RET_D(napi_get_value_bool(env, argv[0], &(ctx->forceCPU)) == napi_ok, nullptr,
                EFFECT_LOG_E("FilterNapi: GetPixelMapAsync parsing forceCPU fail"));
        } else if (EffectKitNapiUtils::GetInstance().GetType(env, argv[0]) == napi_function) {
            napi_create_reference(env, argv[0], 1, &(ctx->callback));
        }
    }

    if (ctx->callback == nullptr) {
        napi_create_promise(env, &(ctx->deferred), &result);
    }

    if (ctx->filterNapi != nullptr) {
        {
            std::unique_lock<std::shared_mutex> lock(filterNapiManagerMutex);
            filterNapiManager[ctx->filterNapi].store(false);
        }

        {
            std::lock_guard<std::mutex> lock(ctx->filterNapi->tagStatsMutex_);
            ctx->tagId = ctx->filterNapi->customTagId_;
            ctx->tagName = ctx->filterNapi->customTagName_;
        }
    }

    const char* workName = isHighPriority ? "GetPixelMapAsyncHighPrio" : "GetPixelMapAsync";
    napi_qos_t qos = isHighPriority ? napi_qos_user_initiated : napi_qos_default;
    
    if (!ctx->errorMsg.empty()) {
        EffectKitNapiUtils::GetInstance().CreateAsyncWork(
            env, status, "GetPixelMapAsyncError",
            [](napi_env env, void* data) { EFFECT_LOG_E("FilterNapi GetPixelMapAsync extracting param fail"); },
            GetPixelMapAsyncErrorComplete, ctx, ctx->work, qos);
    } else {
        EffectKitNapiUtils::GetInstance().CreateAsyncWork(
            env, status, workName, GetPixelMapAsyncExecute, GetPixelMapAsyncComplete,
            ctx, ctx->work, qos);
    }
    if (status != napi_ok) {
        if (ctx->callback != nullptr) {
            napi_delete_reference(env, ctx->callback);
        }
        if (ctx->deferred != nullptr) {
            const char* errorStr = isHighPriority ? "FilterNapi GetPixelMapAsyncHighPrio creating async work fail"
                : "FilterNapi GetPixelMapAsync creating async work fail";
            napi_create_string_utf8(env, errorStr, NAPI_AUTO_LENGTH, &result);
            napi_reject_deferred(env, ctx->deferred, result);
        }
        EFFECT_LOG_E("FilterNapi %{public}s creating async work fail", workName);
    }
    return result;
}
 
napi_value FilterNapi::GetPixelMapAsync(napi_env env, napi_callback_info info)
{
    return GetPixelMapAsyncCommon(env, info, false);
}
 
napi_value FilterNapi::GetPixelMapAsyncHighPriority(napi_env env, napi_callback_info info)
{
    return GetPixelMapAsyncCommon(env, info, true);
}

napi_value FilterNapi::Blur(napi_env env, napi_callback_info info)
{
    size_t argc = NUM_2;
    napi_value argv[NUM_2];
    napi_value _this;
    napi_status status;
    EFFECT_JS_ARGS(env, info, status, argc, argv, _this);
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok, nullptr, EFFECT_LOG_E("FilterNapi Blur parsing input fail"));

    float radius = 0.0f;
    if (EffectKitNapiUtils::GetInstance().GetType(env, argv[NUM_0]) == napi_number) {
        double scale = -1.0f;
        if (napi_get_value_double(env, argv[NUM_0], &scale) == napi_ok) {
            if (scale >= 0) {
                radius = static_cast<float>(scale);
            }
        }
    }
    auto tileMode = Drawing::TileMode::DECAL;
    if (argc == NUM_1) {
        EFFECT_LOG_D("FilterNapi parsing input with default drawingTileMode.");
    } else if (argc >= NUM_2) {
        int32_t drawingTileMode = 0;
        EFFECT_NAPI_CHECK_RET_D(napi_get_value_int32(env, argv[1], &drawingTileMode) == napi_ok,
            nullptr, EFFECT_LOG_E("FilterNapi Blur parsing tileMode fail"));
        EFFECT_NAPI_CHECK_RET_D(drawingTileMode >= static_cast<int32_t>(Drawing::TileMode::CLAMP) &&
            drawingTileMode <= static_cast<int32_t>(Drawing::TileMode::DECAL),
            nullptr, EFFECT_LOG_E("FilterNapi Blur invalid tileMode"));
        tileMode = static_cast<Drawing::TileMode>(drawingTileMode);
    } else {
        // nothing to do
    }

    FilterNapi* thisFilter = nullptr;
    status = napi_unwrap_s(env, _this, &FilterNapi::NAPI_TYPE_TAG, reinterpret_cast<void**>(&thisFilter));
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok && thisFilter != nullptr, nullptr,
        EFFECT_LOG_E("FilterNapi Blur napi_unwrap fail"));

    auto blur = EffectImageFilter::Blur(radius, tileMode);
    EFFECT_NAPI_CHECK_RET_D(blur != nullptr, nullptr,
        EFFECT_LOG_E("FilterNapi Blur create filter fail"));
    thisFilter->AddEffectFilter(blur, FILTER_TYPE_BLUR);
    return _this;
}

// Shared parse helpers defined further below in this file
static bool GetObjectProperty(napi_env env, napi_value obj, const char* name, napi_value& value);
static void ParsePoint(napi_env env, napi_value val, Drawing::PointF& point);
static void ParseColor(napi_env env, napi_value val, Drawing::Color& color);
static uint32_t ParseShadowOptions(napi_env env, napi_value val, ShadowOptions& shadowOptions);

// Numeric fields are declared double in ETS; parse double and cast once at assignment.
// Every consumer narrows to float, so values beyond the float range are rejected as well
static bool GetDoubleProperty(napi_env env, napi_value obj, const char* name, double& value)
{
    napi_value prop = nullptr;
    if (napi_get_named_property(env, obj, name, &prop) != napi_ok ||
        EffectKitNapiUtils::GetInstance().GetType(env, prop) != napi_number) {
        return false;
    }
    if (napi_get_value_double(env, prop, &value) != napi_ok || !std::isfinite(value) ||
        std::abs(value) > static_cast<double>(std::numeric_limits<float>::max())) {
        return false;
    }
    return true;
}

// common2D.Point object with optional x/y: an absent coordinate defaults to 0
static bool ParsePointFromJsObject(napi_env env, napi_value jsObject, const char* name, Vector2f& out)
{
    napi_value value = nullptr;
    if (!GetObjectProperty(env, jsObject, name, value)) {
        return false;
    }
    auto getCoordinate = [env](napi_value coordValue, double& coord) {
        if (EffectKitNapiUtils::GetInstance().GetType(env, coordValue) == napi_undefined) {
            coord = 0.0;
            return true;
        }
        return napi_get_value_double(env, coordValue, &coord) == napi_ok && std::isfinite(coord);
    };
    napi_value xValue = nullptr;
    napi_value yValue = nullptr;
    double x = 0.0;
    double y = 0.0;
    if (napi_get_named_property(env, value, "x", &xValue) != napi_ok ||
        napi_get_named_property(env, value, "y", &yValue) != napi_ok ||
        !getCoordinate(xValue, x) || !getCoordinate(yValue, y)) {
        return false;
    }
    out = Vector2f(static_cast<float>(x), static_cast<float>(y));
    return true;
}

// embossParam fields are required; edgeLightIntensity + edgeDarkIntensity are packed
// into the Vector2f pair and numeric fields parse double per the ETS declarations
static uint32_t ParseEmbossParam(napi_env env, napi_value val, Drawing::GEStickerEmbossFilterParams& params)
{
    napi_valuetype type = EffectKitNapiUtils::GetInstance().GetType(env, val);
    if (type != napi_object) {
        EFFECT_LOG_E("FilterNapi ParseEmbossParam is not an object");
        return ERR_INVALID_PARAM;
    }

    double refractionRate = 0.0;
    double dirIntensity = 0.0;
    double edgeLightWidth = 0.0;
    double edgeLightFeatherRate = 0.0;
    double edgeLightIntensity = 0.0;
    double edgeDarkIntensity = 0.0;
    double spotLightIntensity = 0.0;
    double specPow = 0.0;
    double specIntensity = 0.0;
    if (!GetDoubleProperty(env, val, "refractionRate", refractionRate) ||
        !GetDoubleProperty(env, val, "dirIntensity", dirIntensity) ||
        !GetDoubleProperty(env, val, "edgeLightWidth", edgeLightWidth) ||
        !GetDoubleProperty(env, val, "edgeLightFeatherRate", edgeLightFeatherRate) ||
        !GetDoubleProperty(env, val, "edgeLightIntensity", edgeLightIntensity) ||
        !GetDoubleProperty(env, val, "edgeDarkIntensity", edgeDarkIntensity) ||
        !ParsePointFromJsObject(env, val, "spotLightCenter", params.spotLightCenter) ||
        !GetDoubleProperty(env, val, "spotLightIntensity", spotLightIntensity) ||
        !GetDoubleProperty(env, val, "specPow", specPow) ||
        !GetDoubleProperty(env, val, "specIntensity", specIntensity)) {
        EFFECT_LOG_E("FilterNapi ParseEmbossParam missing required field");
        return ERR_INVALID_PARAM;
    }
    params.refractionRate = static_cast<float>(refractionRate);
    params.dirIntensity = static_cast<float>(dirIntensity);
    params.edgeLightWidth = static_cast<float>(edgeLightWidth);
    params.edgeLightFeatherRate = static_cast<float>(edgeLightFeatherRate);
    params.spotLightIntensity = static_cast<float>(spotLightIntensity);
    params.specPow = static_cast<float>(specPow);
    params.specIntensity = static_cast<float>(specIntensity);
    params.edgeLightIntensity = Vector2f(static_cast<float>(edgeLightIntensity),
        static_cast<float>(edgeDarkIntensity));
    return SUCCESS;
}

napi_value FilterNapi::Emboss(napi_env env, napi_callback_info info)
{
    // Signature: emboss(outlineWidth, embossParam)
    // argv[0] = outlineWidth (required, number)
    // argv[1] = embossParam (required, EmbossParam with 10 required fields)
    size_t argc = NUM_2;
    napi_value argv[NUM_2];
    napi_value _this = nullptr;
    napi_status status;
    EFFECT_JS_ARGS(env, info, status, argc, argv, _this);
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok && argc == NUM_2 &&
        EffectKitNapiUtils::GetInstance().GetType(env, argv[NUM_0]) == napi_number &&
        EffectKitNapiUtils::GetInstance().GetType(env, argv[NUM_1]) == napi_object, _this,
        EFFECT_LOG_E("FilterNapi Emboss parsing input fail"));

    double outlineWidth = 0.0;
    if (napi_get_value_double(env, argv[NUM_0], &outlineWidth) != napi_ok ||
        !std::isfinite(outlineWidth) || outlineWidth < 0.0) {
        EFFECT_LOG_E("FilterNapi Emboss outlineWidth is invalid, skip this filter");
        return _this;
    }

    auto params = std::make_shared<Drawing::GEStickerEmbossFilterParams>();
    EFFECT_NAPI_CHECK_RET_D(params != nullptr, _this,
        EFFECT_LOG_E("FilterNapi Emboss params is nullptr"));
    params->outlineWidth = static_cast<float>(outlineWidth);
    uint32_t res = ParseEmbossParam(env, argv[NUM_1], *params);
    EFFECT_NAPI_CHECK_RET_D(res == SUCCESS, _this,
        EFFECT_LOG_E("FilterNapi Emboss parse embossParam fail, skip this filter"));

    FilterNapi* thisFilter = nullptr;
    status = napi_unwrap_s(env, _this, &FilterNapi::NAPI_TYPE_TAG, reinterpret_cast<void**>(&thisFilter));
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok && thisFilter != nullptr, _this,
        EFFECT_LOG_E("FilterNapi Emboss napi_unwrap fail"));

    // the sticker is the effect chain input image, supplied by EffectImageChain on apply
    auto emboss = EffectImageFilter::StickerEmboss(params);
    EFFECT_NAPI_CHECK_RET_D(emboss != nullptr, _this,
        EFFECT_LOG_E("FilterNapi Emboss create filter fail"));
    thisFilter->AddEffectFilter(emboss, FILTER_TYPE_EMBOSS);
    return _this;
}

// map the parsed ShadowOptions onto the sticker laser shader params, normalizing the
// 0-255 color channels into 0-1
static void FillLaserShadowParams(const ShadowOptions& options, Drawing::GEStickerLaserShaderParams& params)
{
    constexpr float rgbaColorMax = 255.0f;
    params.elevationShadowRadius = options.radius;
    params.shadowDistance = options.shadowDistance;
    params.lightDir = Vector2f(options.lightDirection.GetX(), options.lightDirection.GetY());
    params.elevationShadowColor = Vector4f(options.color.GetRed() / rgbaColorMax,
        options.color.GetGreen() / rgbaColorMax, options.color.GetBlue() / rgbaColorMax,
        options.color.GetAlpha() / rgbaColorMax);
}

napi_value FilterNapi::Iridescence(napi_env env, napi_callback_info info)
{
    // Signature: iridescence(iridescenceParam, outlineWidth?, shadowOptions?)
    // argv[0] = iridescenceParam (required, IridescenceParam)
    //           Fields: frequency : float - required
    //                   direction : common2D.Point - required
    //                   progress  : float - required
    // argv[1] = outlineWidth (optional, number) - default 0.0
    // argv[2] = shadowOptions (optional, ShadowOptions)
    //           Fields: radius         : float - optional, default 0 (no shadow)
    //                   lightDirection : common2D.Point - optional, default (0, 0)
    //                   shadowDistance : float - optional, default 0
    //                   color          : common2D.Color - optional, default black {0, 0, 0, 26}
    size_t argc = NUM_3;
    napi_value argv[NUM_3];
    napi_value _this = nullptr;
    napi_status status;
    EFFECT_JS_ARGS(env, info, status, argc, argv, _this);
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok && argc >= NUM_1 && argc <= NUM_3 &&
        EffectKitNapiUtils::GetInstance().GetType(env, argv[NUM_0]) == napi_object, _this,
        EFFECT_LOG_E("FilterNapi Iridescence parsing input fail"));

    auto params = std::make_shared<Drawing::GEStickerLaserShaderParams>();
    EFFECT_NAPI_CHECK_RET_D(params != nullptr, _this,
        EFFECT_LOG_E("FilterNapi Iridescence params is nullptr"));

    double frequency = 0.0;
    double progress = 0.0;
    EFFECT_NAPI_CHECK_RET_D(
        GetDoubleProperty(env, argv[NUM_0], "frequency", frequency) &&
        ParsePointFromJsObject(env, argv[NUM_0], "direction", params->direction) &&
        GetDoubleProperty(env, argv[NUM_0], "progress", progress), _this,
        EFFECT_LOG_E("FilterNapi Iridescence parse iridescenceParam fail"));
    params->frequency = static_cast<float>(frequency);
    params->progress = static_cast<float>(progress);

    if (argc > NUM_1 && EffectKitNapiUtils::GetInstance().GetType(env, argv[NUM_1]) == napi_number) {
        double outlineWidth = 0.0;
        if (napi_get_value_double(env, argv[NUM_1], &outlineWidth) == napi_ok &&
            std::isfinite(outlineWidth) && outlineWidth >= 0.0) {
            params->outlineWidth = static_cast<float>(outlineWidth);
        }
    }

    // reuse the outline/halftone shadow parsing: same clamps, same ShadowOptions defaults
    if (argc > NUM_2 && EffectKitNapiUtils::GetInstance().GetType(env, argv[NUM_2]) == napi_object) {
        ShadowOptions options;
        if (ParseShadowOptions(env, argv[NUM_2], options) == SUCCESS) {
            FillLaserShadowParams(options, *params);
        }
    }

    FilterNapi* thisFilter = nullptr;
    status = napi_unwrap_s(env, _this, &FilterNapi::NAPI_TYPE_TAG, reinterpret_cast<void**>(&thisFilter));
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok && thisFilter != nullptr, _this,
        EFFECT_LOG_E("FilterNapi Iridescence napi_unwrap fail"));

    // the sticker is the effect chain input image, supplied by EffectImageChain on apply
    auto iridescence = EffectImageFilter::StickerLaserShader(params);
    EFFECT_NAPI_CHECK_RET_D(iridescence != nullptr, _this,
        EFFECT_LOG_E("FilterNapi Iridescence create filter fail"));
    thisFilter->AddEffectFilter(iridescence, FILTER_TYPE_IRIDESCENCE);
    return _this;
}

static uint32_t ParseBlurRadius(napi_env env, napi_value param, double &blurRadius)
{
    if (EffectKitNapiUtils::GetInstance().GetType(env, param) != napi_number) {
        EFFECT_LOG_E("FilterNapi EllipticalGradientBlur parsing blurRadius fail, not a number");
        return ERR_INVALID_PARAM;
    }
    if (napi_get_value_double(env, param, &blurRadius) != napi_ok) {
        EFFECT_LOG_E("FilterNapi EllipticalGradientBlur parsing blurRadius fail");
        return ERR_INVALID_PARAM;
    }
    if (!std::isfinite(blurRadius)) {
        EFFECT_LOG_E("FilterNapi EllipticalGradientBlur parsing blurRadius fail, not finite");
        return ERR_INVALID_PARAM;
    }
    return SUCCESS;
}

static uint32_t ParseCenter(napi_env env, napi_value param, double &centerX, double &centerY)
{
    if (EffectKitNapiUtils::GetInstance().GetType(env, param) != napi_object) {
        EFFECT_LOG_E("FilterNapi EllipticalGradientBlur parsing center fail, not an object");
        return ERR_INVALID_PARAM;
    }
    uint32_t arrayLength = 0;
    if (napi_get_array_length(env, param, &arrayLength) != napi_ok || arrayLength != NUM_2) {
        EFFECT_LOG_E("FilterNapi EllipticalGradientBlur invalid center array");
        return ERR_INVALID_PARAM;
    }
    napi_value centerXValue;
    napi_value centerYValue;
    if (napi_get_element(env, param, NUM_0, &centerXValue) != napi_ok ||
        napi_get_element(env, param, NUM_1, &centerYValue) != napi_ok) {
        EFFECT_LOG_E("FilterNapi EllipticalGradientBlur parsing center element fail");
        return ERR_INVALID_PARAM;
    }
    if (napi_get_value_double(env, centerXValue, &centerX) != napi_ok ||
        napi_get_value_double(env, centerYValue, &centerY) != napi_ok) {
        EFFECT_LOG_E("FilterNapi EllipticalGradientBlur parsing center fail");
        return ERR_INVALID_PARAM;
    }
    // napi_get_value_double returns napi_ok for NaN and +/-Infinity (legal JS numbers), so
    // non-finite values are rejected here before they reach the blur shader math
    if (!std::isfinite(centerX) || !std::isfinite(centerY)) {
        EFFECT_LOG_E("FilterNapi EllipticalGradientBlur parsing center fail, not finite");
        return ERR_INVALID_PARAM;
    }
    return SUCCESS;
}

static uint32_t ParseMaskRadius(napi_env env, napi_value param, double &maskRadiusX, double &maskRadiusY)
{
    if (EffectKitNapiUtils::GetInstance().GetType(env, param) != napi_object) {
        EFFECT_LOG_E("FilterNapi EllipticalGradientBlur parsing maskRadius fail, not an object");
        return ERR_INVALID_PARAM;
    }
    uint32_t arrayLength = 0;
    if (napi_get_array_length(env, param, &arrayLength) != napi_ok || arrayLength != NUM_2) {
        EFFECT_LOG_E("FilterNapi EllipticalGradientBlur invalid maskRadius array");
        return ERR_INVALID_PARAM;
    }
    napi_value maskRadiusXValue;
    napi_value maskRadiusYValue;
    if (napi_get_element(env, param, NUM_0, &maskRadiusXValue) != napi_ok ||
        napi_get_element(env, param, NUM_1, &maskRadiusYValue) != napi_ok) {
        EFFECT_LOG_E("FilterNapi EllipticalGradientBlur parsing maskRadius element fail");
        return ERR_INVALID_PARAM;
    }
    if (napi_get_value_double(env, maskRadiusXValue, &maskRadiusX) != napi_ok ||
        napi_get_value_double(env, maskRadiusYValue, &maskRadiusY) != napi_ok) {
        EFFECT_LOG_E("FilterNapi EllipticalGradientBlur parsing maskRadius fail");
        return ERR_INVALID_PARAM;
    }
    if (!std::isfinite(maskRadiusX) || !std::isfinite(maskRadiusY)) {
        EFFECT_LOG_E("FilterNapi EllipticalGradientBlur parsing maskRadius fail, not finite");
        return ERR_INVALID_PARAM;
    }
    return SUCCESS;
}

static uint32_t ParseFractionStopElement(
    napi_env env, napi_value element, std::vector<float> &positions, std::vector<float> &degrees)
{
    // Non-object elements are tolerated and skipped, preserving the upstream parse behavior
    if (EffectKitNapiUtils::GetInstance().GetType(env, element) != napi_object) {
        return SUCCESS;
    }
    uint32_t innerArrayLength = 0;
    if (napi_get_array_length(env, element, &innerArrayLength) != napi_ok || innerArrayLength != NUM_2) {
        EFFECT_LOG_E(
            "FilterNapi EllipticalGradientBlur parsing fractionStops fail, inner array length should be 2.");
        return ERR_INVALID_PARAM;
    }
    napi_value positionValue;
    napi_value degreeValue;
    if (napi_get_element(env, element, 0, &positionValue) != napi_ok ||
        napi_get_element(env, element, 1, &degreeValue) != napi_ok) {
        EFFECT_LOG_E("FilterNapi EllipticalGradientBlur parsing fractionStops inner element fail");
        return ERR_INVALID_PARAM;
    }

    double positionDouble = 0.0;
    double degreeDouble = 0.0;
    if (napi_get_value_double(env, positionValue, &positionDouble) != napi_ok ||
        napi_get_value_double(env, degreeValue, &degreeDouble) != napi_ok) {
        EFFECT_LOG_E("FilterNapi EllipticalGradientBlur parsing fractionStops value fail");
        return ERR_INVALID_PARAM;
    }
    if (!std::isfinite(positionDouble) || !std::isfinite(degreeDouble)) {
        EFFECT_LOG_E("FilterNapi EllipticalGradientBlur parsing fractionStops value fail, not finite");
        return ERR_INVALID_PARAM;
    }

    positions.emplace_back(static_cast<float>(positionDouble));
    degrees.emplace_back(static_cast<float>(degreeDouble));
    return SUCCESS;
}

static uint32_t ParseFractionStops(
    napi_env env, napi_value param, std::vector<float> &positions, std::vector<float> &degrees)
{
    if (EffectKitNapiUtils::GetInstance().GetType(env, param) != napi_object) {
        EFFECT_LOG_E("FilterNapi EllipticalGradientBlur parsing fractionStops fail");
        return ERR_INVALID_PARAM;
    }
    uint32_t arrayLength = 0;
    if (napi_get_array_length(env, param, &arrayLength) != napi_ok) {
        EFFECT_LOG_E("FilterNapi EllipticalGradientBlur parsing fractionStops array length fail");
        return ERR_INVALID_PARAM;
    }
    uint32_t loopLimit = std::min(arrayLength, FRACTION_STOPS_NUM_LIMIT);
    if (arrayLength > FRACTION_STOPS_NUM_LIMIT) {
        EFFECT_LOG_E("FilterNapi EllipticalGradientBlur fractionStops length %{public}u exceeds limit %{public}u,"
            " truncated", arrayLength, FRACTION_STOPS_NUM_LIMIT);
    }

    for (uint32_t i = 0; i < loopLimit; ++i) {
        napi_value element;
        if (napi_get_element(env, param, i, &element) != napi_ok) {
            EFFECT_LOG_E("FilterNapi EllipticalGradientBlur parsing fractionStops element fail");
            return ERR_INVALID_PARAM;
        }

        if (ParseFractionStopElement(env, element, positions, degrees) == ERR_INVALID_PARAM) {
            return ERR_INVALID_PARAM;
        }
    }
    return SUCCESS;
}

napi_value FilterNapi::EllipticalGradientBlur(napi_env env, napi_callback_info info)
{
    const size_t requireArgc = NUM_4;
    size_t argc = NUM_4;
    napi_value argv[NUM_4];
    napi_value _this;
    napi_status status;
    EFFECT_JS_ARGS(env, info, status, argc, argv, _this);
    EFFECT_NAPI_CHECK_RET_D(
        status == napi_ok && argc >= requireArgc, nullptr,
        EFFECT_LOG_E("FilterNapi EllipticalGradientBlur parsing input fail"));

    double blurRadius = 0.0;
    if (ParseBlurRadius(env, argv[NUM_0], blurRadius) == ERR_INVALID_PARAM) {
        return nullptr;
    }

    double centerX = 0.0;
    double centerY = 0.0;
    if (ParseCenter(env, argv[NUM_1], centerX, centerY) == ERR_INVALID_PARAM) {
        return nullptr;
    }

    double maskRadiusX = 0.0;
    double maskRadiusY = 0.0;
    if (ParseMaskRadius(env, argv[NUM_2], maskRadiusX, maskRadiusY) == ERR_INVALID_PARAM) {
        return nullptr;
    }

    std::vector<float> positions;
    std::vector<float> degrees;
    if (ParseFractionStops(env, argv[NUM_3], positions, degrees) == ERR_INVALID_PARAM) {
        return nullptr;
    }

    FilterNapi *thisFilter = nullptr;
    status = napi_unwrap_s(env, _this, &FilterNapi::NAPI_TYPE_TAG, reinterpret_cast<void **>(&thisFilter));
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok && thisFilter != nullptr,
                            nullptr, EFFECT_LOG_E("FilterNapi EllipticalGradientBlur napi_unwrap fail"));

    auto ellipticalGradientBlur = EffectImageFilter::EllipticalGradientBlur(
        static_cast<float>(blurRadius),
        static_cast<float>(centerX),
        static_cast<float>(centerY),
        static_cast<float>(maskRadiusX),
        static_cast<float>(maskRadiusY),
        positions,
        degrees);
    EFFECT_NAPI_CHECK_RET_D(ellipticalGradientBlur != nullptr, nullptr,
        EFFECT_LOG_E("FilterNapi EllipticalGradientBlur create filter fail"));
    thisFilter->AddEffectFilter(ellipticalGradientBlur, FILTER_TYPE_ELLIPTICAL_GRADIENT_BLUR);

#ifndef CROSS_PLATFORM
    HISTOGRAM_BOOLEAN("Arkgraphics2d.EffectKit.ellipticalGradientBlur", 1);
#endif
    return _this;
}

napi_value FilterNapi::Brightness(napi_env env, napi_callback_info info)
{
    const size_t requireArgc = NUM_1;
    size_t realArgc = NUM_1;
    napi_value argv[NUM_1];
    napi_value _this;
    napi_status status;
    EFFECT_JS_ARGS(env, info, status, realArgc, argv, _this);
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok && realArgc == requireArgc, nullptr,
        EFFECT_LOG_E("FilterNapi Brightness parsing input fail"));

    float fBright = 0.0f;
    if (EffectKitNapiUtils::GetInstance().GetType(env, argv[NUM_0]) == napi_number) {
        double dBright = -1.0f;
        if (napi_get_value_double(env, argv[NUM_0], &dBright) == napi_ok) {
            if (dBright >= 0 && dBright <= 1) {
                fBright = static_cast<float>(dBright);
            }
        }
    }

    FilterNapi* thisFilter = nullptr;
    status = napi_unwrap_s(env, _this, &FilterNapi::NAPI_TYPE_TAG, reinterpret_cast<void**>(&thisFilter));
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok && thisFilter != nullptr, nullptr,
        EFFECT_LOG_E("FilterNapi Brightness napi_unwrap fail"));
    auto brightness = EffectImageFilter::Brightness(fBright);
    EFFECT_NAPI_CHECK_RET_D(brightness != nullptr, nullptr,
        EFFECT_LOG_E("FilterNapi Brightness create filter fail"));
    thisFilter->AddEffectFilter(brightness, FILTER_TYPE_BRIGHTNESS);

#ifndef CROSS_PLATFORM
    HISTOGRAM_BOOLEAN("Arkgraphics2d.EffectKit.brightness", 1);
#endif
    return _this;
}

napi_value FilterNapi::Grayscale(napi_env env, napi_callback_info info)
{
    napi_value _this;
    napi_status status;
    EFFECT_JS_NO_ARGS(env, info, status, _this);
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok, nullptr, EFFECT_LOG_E("FilterNapi Grayscale parsing input fail"));
    FilterNapi* thisFilter = nullptr;
    status = napi_unwrap_s(env, _this, &FilterNapi::NAPI_TYPE_TAG, reinterpret_cast<void**>(&thisFilter));
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok && thisFilter != nullptr, nullptr,
        EFFECT_LOG_E("FilterNapi Grayscale napi_unwrap fail"));
    auto grayscale = EffectImageFilter::Grayscale();
    EFFECT_NAPI_CHECK_RET_D(grayscale != nullptr, nullptr,
        EFFECT_LOG_E("FilterNapi Grayscale create filter fail"));
    thisFilter->AddEffectFilter(grayscale, FILTER_TYPE_GRAYSCALE);

#ifndef CROSS_PLATFORM
    HISTOGRAM_BOOLEAN("Arkgraphics2d.EffectKit.grayscale", 1);
#endif
    return _this;
}

napi_value FilterNapi::Invert(napi_env env, napi_callback_info info)
{
    napi_value _this;
    napi_status status;
    EFFECT_JS_NO_ARGS(env, info, status, _this);
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok, nullptr, EFFECT_LOG_E("FilterNapi Invert parsing input fail"));
    FilterNapi* thisFilter = nullptr;
    status = napi_unwrap_s(env, _this, &FilterNapi::NAPI_TYPE_TAG, reinterpret_cast<void**>(&thisFilter));
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok && thisFilter != nullptr, nullptr,
        EFFECT_LOG_E("FilterNapi Invert napi_unwrap fail"));
    auto invert = EffectImageFilter::Invert();
    EFFECT_NAPI_CHECK_RET_D(invert != nullptr, nullptr,
        EFFECT_LOG_E("FilterNapi Invert create filter fail"));
    thisFilter->AddEffectFilter(invert, FILTER_TYPE_INVERT);

#ifndef CROSS_PLATFORM
    HISTOGRAM_BOOLEAN("Arkgraphics2d.EffectKit.invert", 1);
#endif
    return _this;
}

static uint32_t ParseColorMatrix(napi_env env, napi_value val, Drawing::ColorMatrix &colorMatrix)
{
    bool isArray = false;
    napi_is_array(env, val, &isArray);
    if (!isArray) {
        EFFECT_LOG_E("Parse color matrix is not an array");
        return ERR_INVALID_PARAM;
    }

    uint32_t len = 0;
    if (napi_get_array_length(env, val, &len) != napi_ok ||
        len != Drawing::ColorMatrix::MATRIX_SIZE) {
        EFFECT_LOG_E("Parse color matrix napi_get_array_length fail %{public}u", len);
        return ERR_INVALID_PARAM;
    }

    float matrix[Drawing::ColorMatrix::MATRIX_SIZE] = { 0 };
    for (size_t i = 0; i < len; i++) {
        napi_value item;
        if (napi_get_element(env, val, i, &item) != napi_ok) {
            EFFECT_LOG_E("Parse color matrix napi_get_element fail %{public}zu", i);
            return ERR_INVALID_PARAM;
        }
        double itemVal = 0.0;
        if (napi_get_value_double(env, item, &itemVal) != napi_ok) {
            EFFECT_LOG_E("Parsing format in item fail %{public}zu", i);
            return ERR_INVALID_PARAM;
        }
        matrix[i] = static_cast<float>(itemVal);
        EFFECT_LOG_D("FilterNapi color matrix [%{public}zu] = %{public}f.", i, matrix[i]);
    }
    colorMatrix.SetArray(matrix);
    return SUCCESS;
}

napi_value FilterNapi::SetColorMatrix(napi_env env, napi_callback_info info)
{
    const size_t requireArgc = NUM_1;
    size_t realArgc = NUM_1;
    napi_value argv[NUM_1];
    napi_value _this;
    napi_status status;
    uint32_t res = 0;
    Drawing::ColorMatrix colorMatrix;
    EFFECT_JS_ARGS(env, info, status, realArgc, argv, _this);
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok && realArgc == requireArgc, nullptr,
        EFFECT_LOG_E("FilterNapi SetColorMatrix parsing input fail"));
    
    res = ParseColorMatrix(env, argv[NUM_0], colorMatrix);
    EFFECT_NAPI_CHECK_RET_D(res == SUCCESS, nullptr, EFFECT_LOG_E("FilterNapi SetColorMatrix Color matrix mismatch"));

    FilterNapi* thisFilter = nullptr;
    status = napi_unwrap_s(env, _this, &FilterNapi::NAPI_TYPE_TAG, reinterpret_cast<void**>(&thisFilter));
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok && thisFilter != nullptr, nullptr,
        EFFECT_LOG_E("FilterNapi SetColorMatrix napi_unwrap fail"));
    auto applyColorMatrix = EffectImageFilter::ApplyColorMatrix(colorMatrix);
    EFFECT_NAPI_CHECK_RET_D(applyColorMatrix != nullptr, nullptr,
        EFFECT_LOG_E("FilterNapi SetColorMatrix create filter fail"));
    thisFilter->AddEffectFilter(applyColorMatrix, FILTER_TYPE_SET_COLOR_MATRIX);

#ifndef CROSS_PLATFORM
    HISTOGRAM_BOOLEAN("Arkgraphics2d.EffectKit.setColorMatrix", 1);
#endif
    return _this;
}

napi_value FilterNapi::SetGpuResourceTag(napi_env env, napi_callback_info info)
{
    const size_t requireArgc = NUM_2;
    size_t realArgc = NUM_2;
    napi_value argv[NUM_2];
    napi_value _this;
    napi_status status;
    EFFECT_JS_ARGS(env, info, status, realArgc, argv, _this);
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok && realArgc == requireArgc, nullptr,
        EFFECT_LOG_E("FilterNapi SetGpuResourceTag parsing input fail"));

    uint32_t tagId = 0;
    EFFECT_NAPI_CHECK_RET_D(napi_get_value_uint32(env, argv[NUM_0], &tagId) == napi_ok, nullptr,
        EFFECT_LOG_E("FilterNapi SetGpuResourceTag parsing tagId fail"));
    size_t nameLen = 0;
    EFFECT_NAPI_CHECK_RET_D(napi_get_value_string_utf8(env, argv[NUM_1], nullptr, 0, &nameLen) == napi_ok,
        nullptr, EFFECT_LOG_E("FilterNapi SetGpuResourceTag parsing tagName fail"));
    constexpr size_t MAX_CUSTOM_TAG_NAME_LEN = 64;
    // The fetch buffer is capped at the parse limit: napi_get_value_string_utf8 truncates
    // oversized strings at UTF-8 sequence boundaries and null-terminates, so the overlong
    // tail is not copied at all.
    const size_t parseLen = std::min(nameLen, MAX_CUSTOM_TAG_NAME_LEN);
    std::vector<char> nameBuf(parseLen + 1);
    EFFECT_NAPI_CHECK_RET_D(
        napi_get_value_string_utf8(env, argv[NUM_1], nameBuf.data(), nameBuf.size(), &nameLen) == napi_ok,
        nullptr, EFFECT_LOG_E("FilterNapi SetGpuResourceTag get tagName fail"));
    std::string tagName(nameBuf.data(), nameLen);

    FilterNapi* thisFilter = nullptr;
    status = napi_unwrap_s(env, _this, &FilterNapi::NAPI_TYPE_TAG, reinterpret_cast<void**>(&thisFilter));
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok && thisFilter != nullptr, nullptr,
        EFFECT_LOG_E("FilterNapi SetGpuResourceTag napi_unwrap fail"));
    {
        std::lock_guard<std::mutex> lock(thisFilter->tagStatsMutex_);
        thisFilter->customTagId_ = tagId;
        thisFilter->customTagName_ = tagName.substr(0, MAX_CUSTOM_TAG_NAME_LEN);
    }

    API_STATS_HISTOGRAM("Arkgraphics2d.EffectKit.setGpuResourceTag", 1);
    return _this;
}

napi_value FilterNapi::GetGpuMemoryStatistics(napi_env env, napi_callback_info info)
{
    napi_value _this;
    napi_status status;
    EFFECT_JS_NO_ARGS(env, info, status, _this);
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok, nullptr,
        EFFECT_LOG_E("FilterNapi GetGpuMemoryStatistics parsing input fail"));
    FilterNapi* thisFilter = nullptr;
    status = napi_unwrap_s(env, _this, &FilterNapi::NAPI_TYPE_TAG, reinterpret_cast<void**>(&thisFilter));
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok && thisFilter != nullptr, nullptr,
        EFFECT_LOG_E("FilterNapi GetGpuMemoryStatistics napi_unwrap fail"));
    std::string statistics;
    {
        std::lock_guard<std::mutex> lock(thisFilter->tagStatsMutex_);
        statistics = thisFilter->gpuMemoryStatistics_;
    }
    napi_value result = nullptr;
    status = napi_create_string_utf8(env, statistics.c_str(), statistics.size(), &result);
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok, nullptr,
        EFFECT_LOG_E("FilterNapi GetGpuMemoryStatistics create string fail"));
    API_STATS_HISTOGRAM("Arkgraphics2d.EffectKit.getGpuMemoryStatistics", 1);
    return result;
}

static bool GetObjectProperty(napi_env env, napi_value obj, const char* name, napi_value& value)
{
    napi_value prop = nullptr;
    if (napi_get_named_property(env, obj, name, &prop) != napi_ok) {
        return false;
    }
    napi_valuetype type = napi_undefined;
    if (napi_typeof(env, prop, &type) != napi_ok || type != napi_object) {
        return false;
    }
    value = prop;
    return true;
}

static void ParsePoint(napi_env env, napi_value val, Drawing::PointF& point)
{
    double x = 0.0;
    double y = 0.0;
    if (!GetDoubleProperty(env, val, "x", x) || !GetDoubleProperty(env, val, "y", y)) {
        EFFECT_LOG_E("ParsePoint object property parse fail");
        return;
    }
    point.Set(static_cast<float>(x), static_cast<float>(y));
}

static void ParseColor(napi_env env, napi_value val, Drawing::Color& color)
{
    double r = 0.0;
    double g = 0.0;
    double b = 0.0;
    double a = 0.0;
    if (!GetDoubleProperty(env, val, "red", r) || !GetDoubleProperty(env, val, "green", g) ||
        !GetDoubleProperty(env, val, "blue", b) || !GetDoubleProperty(env, val, "alpha", a)) {
        EFFECT_LOG_E("ParseColor object property parse fail");
        return;
    }
    auto clampChannel = [](double v) -> uint32_t {
        return static_cast<uint32_t>(std::clamp(std::round(v), 0.0, 255.0));
    };
    color.SetRgb(clampChannel(r), clampChannel(g), clampChannel(b), clampChannel(a));
}

static uint32_t ParseShadowOptions(napi_env env, napi_value val, ShadowOptions& shadowOptions)
{
    napi_valuetype type = EffectKitNapiUtils::GetInstance().GetType(env, val);
    if (type != napi_object) {
        EFFECT_LOG_E("FilterNapi ParseShadowOptions is not an object");
        return ERR_INVALID_PARAM;
    }

    double radius = 0.0;
    if (GetDoubleProperty(env, val, "radius", radius)) {
        shadowOptions.radius = std::max(0.0f, static_cast<float>(radius));
    }

    napi_value lightDir = nullptr;
    if (GetObjectProperty(env, val, "lightDirection", lightDir)) {
        ParsePoint(env, lightDir, shadowOptions.lightDirection);
    }

    double shadowDistance = 0.0;
    if (GetDoubleProperty(env, val, "shadowDistance", shadowDistance)) {
        shadowOptions.shadowDistance = std::max(0.0f, static_cast<float>(shadowDistance));
    }

    napi_value colorVal = nullptr;
    if (GetObjectProperty(env, val, "color", colorVal)) {
        ParseColor(env, colorVal, shadowOptions.color);
    }

    return SUCCESS;
}

static uint32_t ParseHalftoneParam(napi_env env, napi_value val, HalftoneParam& halftoneParam)
{
    napi_valuetype type = EffectKitNapiUtils::GetInstance().GetType(env, val);
    if (type != napi_object) {
        EFFECT_LOG_E("FilterNapi ParseHalftoneParam is not an object");
        return ERR_INVALID_PARAM;
    }

    double gridSize = 0.0;
    if (!GetDoubleProperty(env, val, "gridSize", gridSize)) {
        EFFECT_LOG_E("FilterNapi ParseHalftoneParam gridSize is required");
        return ERR_INVALID_PARAM;
    }
    halftoneParam.gridSize = std::max(3.0f, static_cast<float>(gridSize));

    double maxRadiusRatio = 1.0;
    if (GetDoubleProperty(env, val, "maxRadiusRatio", maxRadiusRatio)) {
        halftoneParam.maxRadiusRatio = std::clamp(static_cast<float>(maxRadiusRatio), 0.0f, 1.0f);
    }

    double lumCoeff = 0.0;
    if (GetDoubleProperty(env, val, "lumCoeff", lumCoeff)) {
        halftoneParam.lumCoeff = std::max(0.0f, static_cast<float>(lumCoeff));
    }

    double colorWidthRatio = 0.5;
    if (GetDoubleProperty(env, val, "colorWidthRatio", colorWidthRatio)) {
        halftoneParam.colorWidthRatio = std::clamp(static_cast<float>(colorWidthRatio), 0.0f, 1.0f);
    }

    double saturation = 1.0;
    if (GetDoubleProperty(env, val, "saturation", saturation)) {
        halftoneParam.saturation = std::clamp(static_cast<float>(saturation), 0.0f, 1.0f);
    }

    double smoothness = 0.0;
    if (GetDoubleProperty(env, val, "smoothness", smoothness)) {
        halftoneParam.smoothness = std::max(0.0f, static_cast<float>(smoothness));
    }

    double angle = 0.0;
    if (GetDoubleProperty(env, val, "angle", angle)) {
        halftoneParam.angle = static_cast<float>(angle);
    }

    return SUCCESS;
}

napi_value FilterNapi::Outline(napi_env env, napi_callback_info info)
{
    const size_t requireArgc = NUM_1;
    size_t realArgc = NUM_2;
    napi_value argv[NUM_2];
    napi_value _this;
    napi_status status;
    EFFECT_JS_ARGS(env, info, status, realArgc, argv, _this);
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok, _this, EFFECT_LOG_E("FilterNapi Outline parsing input fail"));

    double dWidth = 0.0;
    if (realArgc < requireArgc || EffectKitNapiUtils::GetInstance().GetType(env, argv[NUM_0]) != napi_number ||
        napi_get_value_double(env, argv[NUM_0], &dWidth) != napi_ok || !std::isfinite(dWidth)) {
        EFFECT_LOG_E("FilterNapi Outline outlineWidth is invalid, skip this filter");
        return _this;
    }
    if (dWidth < 0.0) {
        EFFECT_LOG_I("FilterNapi Outline outlineWidth is negative, clamp to 0");
        dWidth = 0.0;
    }
    float outlineWidth = static_cast<float>(dWidth);

    ShadowOptions shadowOptions;
    if (realArgc >= NUM_2 && EffectKitNapiUtils::GetInstance().GetType(env, argv[NUM_1]) == napi_object) {
        uint32_t res = ParseShadowOptions(env, argv[NUM_1], shadowOptions);
        if (res != SUCCESS) {
            EFFECT_LOG_E("FilterNapi Outline parse shadowOptions fail, use default");
            shadowOptions = ShadowOptions();
        }
    }

    FilterNapi* thisFilter = nullptr;
    status = napi_unwrap_s(env, _this, &FilterNapi::NAPI_TYPE_TAG, reinterpret_cast<void**>(&thisFilter));
    EFFECT_NAPI_CHECK_RET_D(
        status == napi_ok && thisFilter != nullptr, _this, EFFECT_LOG_E("FilterNapi Outline napi_unwrap fail"));
    auto outline = EffectImageFilter::Outline(outlineWidth, shadowOptions);
    EFFECT_NAPI_CHECK_RET_D(outline != nullptr, _this, EFFECT_LOG_E("FilterNapi Outline create filter fail"));
    thisFilter->AddEffectFilter(outline, FILTER_TYPE_OUTLINE);

    API_STATS_HISTOGRAM("Arkgraphics2d.EffectKit.outline", 1);
    return _this;
}

napi_value FilterNapi::Halftone(napi_env env, napi_callback_info info)
{
    const size_t requireArgc = NUM_1;
    size_t realArgc = NUM_3;
    napi_value argv[NUM_3];
    napi_value _this;
    napi_status status;
    EFFECT_JS_ARGS(env, info, status, realArgc, argv, _this);
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok && realArgc >= requireArgc, _this,
        EFFECT_LOG_E("FilterNapi Halftone parsing input fail, skip this filter"));

    HalftoneParam halftoneParam;
    uint32_t res = ParseHalftoneParam(env, argv[NUM_0], halftoneParam);
    EFFECT_NAPI_CHECK_RET_D(
        res == SUCCESS, _this, EFFECT_LOG_E("FilterNapi Halftone parse halftoneParam fail, skip this filter"));

    float outlineWidth = 0.0f;
    if (realArgc >= NUM_2 && EffectKitNapiUtils::GetInstance().GetType(env, argv[NUM_1]) == napi_number) {
        double dWidth = 0.0;
        if (napi_get_value_double(env, argv[NUM_1], &dWidth) == napi_ok && std::isfinite(dWidth) && dWidth >= 0.0) {
            outlineWidth = static_cast<float>(dWidth);
        }
    }

    ShadowOptions shadowOptions;
    if (realArgc >= NUM_3 && EffectKitNapiUtils::GetInstance().GetType(env, argv[NUM_2]) == napi_object) {
        res = ParseShadowOptions(env, argv[NUM_2], shadowOptions);
        if (res != SUCCESS) {
            EFFECT_LOG_E("FilterNapi Halftone parse shadowOptions fail, use default");
            shadowOptions = ShadowOptions();
        }
    }

    FilterNapi* thisFilter = nullptr;
    status = napi_unwrap_s(env, _this, &FilterNapi::NAPI_TYPE_TAG, reinterpret_cast<void**>(&thisFilter));
    EFFECT_NAPI_CHECK_RET_D(
        status == napi_ok && thisFilter != nullptr, _this, EFFECT_LOG_E("FilterNapi Halftone napi_unwrap fail"));
    auto halftone = EffectImageFilter::Halftone(halftoneParam, outlineWidth, shadowOptions);
    EFFECT_NAPI_CHECK_RET_D(halftone != nullptr, _this, EFFECT_LOG_E("FilterNapi Halftone create filter fail"));
    thisFilter->AddEffectFilter(halftone, FILTER_TYPE_HALFTONE);

    API_STATS_HISTOGRAM("Arkgraphics2d.EffectKit.halftone", 1);
    return _this;
}

napi_value FilterNapi::ReleaseGpuContext(napi_env env, napi_callback_info info)
{
    napi_value _this = nullptr;
    napi_status status;
    EFFECT_JS_NO_ARGS(env, info, status, _this);
    EFFECT_NAPI_CHECK_RET_D(status == napi_ok, nullptr,
        EFFECT_LOG_E("FilterNapi ReleaseGpuContext parsing input fail"));
    FilterNapi* thisFilter = nullptr;
    status = napi_unwrap_s(env, _this, &FilterNapi::NAPI_TYPE_TAG, reinterpret_cast<void**>(&thisFilter));
    if (status == napi_ok && thisFilter != nullptr) {
        EffectImageChain::ReleaseGpuContext(nullptr);
    } else {
        EFFECT_LOG_E("FilterNapi ReleaseGpuContext napi_unwrap fail");
    }

    API_STATS_HISTOGRAM("Arkgraphics2d.EffectKit.releaseGpuContext", 1);
    napi_value result = nullptr;
    napi_get_undefined(env, &result);
    return result;
}
}  // namespace Rosen
}  // namespace OHOS
