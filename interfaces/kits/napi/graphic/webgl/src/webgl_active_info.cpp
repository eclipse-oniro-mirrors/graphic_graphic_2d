/*
 * Copyright (c) 2021-2023 Huawei Device Co., Ltd.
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

#include "webgl/webgl_active_info.h"

#include "napi/n_class.h"
#include "napi/n_func_arg.h"
#include "napi/n_val.h"
#include "napi/native_node_api.h"
#include "util/log.h"

namespace OHOS {
namespace Rosen {
using namespace std;

namespace {
constexpr napi_type_tag WEBGL_ACTIVE_INFO_TYPE_TAG = { 0x50630e64b38b468bULL, 0x99c2814f81da6f3cULL };
} // namespace

WebGLActiveInfo* WebGLActiveInfo::GetWebGLActiveInfo(napi_env env, napi_callback_info info)
{
    NFuncArg funcArg(env, info);
    if (!funcArg.InitArgs(NARG_CNT::ZERO)) {
        return nullptr;
    }
    napi_value receiver = funcArg.GetThisVar();
    if (receiver == nullptr) {
        LOGE("WebGLActiveInfo::GetWebGLActiveInfo GetThisVar failed.");
        return nullptr;
    }
    void* entity = nullptr;
    napi_status status = napi_unwrap_s(env, receiver, &WEBGL_ACTIVE_INFO_TYPE_TAG, &entity);
    if (status != napi_ok || entity == nullptr) {
        LOGE("Invalid WebGLActiveInfo receiver.");
        return nullptr;
    }
    return static_cast<WebGLActiveInfo*>(entity);
}

napi_value WebGLActiveInfo::GetActiveName(napi_env env, napi_callback_info info)
{
    WebGLActiveInfo* webGLActiveInfo = GetWebGLActiveInfo(env, info);
    if (webGLActiveInfo == nullptr) {
        LOGE("webGLActiveInfo is nullptr.");
        return nullptr;
    }
    std::string name = webGLActiveInfo->GetActiveName();
    LOGD("WebGLActiveInfo::GetActiveName %s ", name.c_str());
    return NVal::CreateUTF8String(env, name).val_;
}

napi_value WebGLActiveInfo::GetActiveSize(napi_env env, napi_callback_info info)
{
    WebGLActiveInfo* webGLActiveInfo = GetWebGLActiveInfo(env, info);
    if (webGLActiveInfo == nullptr) {
        LOGE("webGLActiveInfo is nullptr.");
        return nullptr;
    }
    int size = webGLActiveInfo->GetActiveSize();
    LOGD("WebGLActiveInfo::GetActiveSize %{public}d ", size);
    napi_value result;
    return (napi_create_int32(env, size, &result) != napi_ok) ? nullptr : result;
}

napi_value WebGLActiveInfo::GetActiveType(napi_env env, napi_callback_info info)
{
    WebGLActiveInfo* webGLActiveInfo = GetWebGLActiveInfo(env, info);
    if (webGLActiveInfo == nullptr) {
        LOGE("webGLActiveInfo is nullptr.");
        return nullptr;
    }
    int type = webGLActiveInfo->GetActiveType();
    LOGD("WebGLActiveInfo::GetActiveType %{public}d", type);
    return NVal::CreateInt64(env, type).val_;
}

napi_value WebGLActiveInfo::Constructor(napi_env env, napi_callback_info info)
{
    NFuncArg funcArg(env, info);
    if (!funcArg.InitArgs(NARG_CNT::ZERO)) {
        return nullptr;
    }

    napi_value receiver = funcArg.GetThisVar();
    unique_ptr<WebGLActiveInfo> webGlActiveInfo = make_unique<WebGLActiveInfo>();
    napi_status status = napi_wrap_s(env, receiver, webGlActiveInfo.get(),
        [](napi_env, void* data, void*) { delete static_cast<WebGLActiveInfo*>(data); },
        nullptr, &WEBGL_ACTIVE_INFO_TYPE_TAG, nullptr);
    if (status != napi_ok) {
        LOGE("napi_wrap_s WebGLActiveInfo failed.");
        return nullptr;
    }
    webGlActiveInfo.release();
    return receiver;
}

bool WebGLActiveInfo::Export(napi_env env, napi_value exports)
{
    vector<napi_property_descriptor> props = {
        NVal::DeclareNapiGetter("name", WebGLActiveInfo::GetActiveName),
        NVal::DeclareNapiGetter("size", WebGLActiveInfo::GetActiveSize),
        NVal::DeclareNapiGetter("type", WebGLActiveInfo::GetActiveType)
    };

    string className = GetClassName();
    bool succ = false;
    napi_value clas = nullptr;
    tie(succ, clas) = NClass::DefineClass(exports_.env_, className, WebGLActiveInfo::Constructor, std::move(props));
    if (!succ) {
        LOGE("DefineClass webGLActiveInfo failed.");
        return false;
    }
    succ = NClass::SaveClass(exports_.env_, className, clas);
    if (!succ) {
        LOGE("SaveClass webGLActiveInfo failed.");
        return false;
    }

    return exports_.AddProp(className, clas);
}

string WebGLActiveInfo::GetClassName()
{
    return WebGLActiveInfo::className;
}
} // namespace Rosen
} // namespace OHOS
