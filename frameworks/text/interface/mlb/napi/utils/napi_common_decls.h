/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef OHOS_NAPI_COMMON_DECLS_H
#define OHOS_NAPI_COMMON_DECLS_H

// Declarations split out of napi_common.h to keep that header within its size limit.
namespace OHOS {
namespace Rosen {
bool OnMakeFontFamilies(napi_env& env, napi_value jsValue, std::vector<std::string> &fontFamilies);

bool SetColorFromJS(napi_env env, napi_value argValue, const std::string& str, Drawing::Color& colorSrc);

bool SetColorFromJS(napi_env env, napi_value argValue, Drawing::Color& colorSrc);

bool GetDecorationFromJS(napi_env env, napi_value argValue, TextStyle& textStyle);

bool GetDecorationFromJSForUpdate(napi_env env, napi_value argValue, TextStyle& textStyle);

bool GetTextStyleFromJS(napi_env env, napi_value argValue, TextStyle& textStyle);
bool GetTextRectFromJS(napi_env env, napi_value argValue, TextRectSize& rect);

bool GetParagraphStyleFromJS(napi_env env, napi_value argValue, TypographyStyle& pographyStyle);

void HandleExtentParagraphStyleProperties(napi_env env, napi_value argValue, TypographyStyle& pographyStyle);

bool GetPlaceholderSpanFromJS(napi_env env, napi_value argValue, PlaceholderSpan& placeholderSpan);

void ParsePartTextStyle(napi_env env, napi_value argValue, TextStyle& textStyle);

void SetTextStyleBaseType(napi_env env, napi_value argValue, TextStyle& textStyle);

void ReceiveFontFeature(napi_env env, napi_value argValue, TextStyle& textStyle);

void ReceiveFontVariation(napi_env env, napi_value argValue, TextStyle& textStyle);

void ReceiveFontTypefaces(napi_env env, napi_value argValue, TextStyle& textStyle);

// Helper functions for fontTypefaces extraction
std::shared_ptr<Drawing::Typeface> ExtractTypefaceFromJS(napi_env env, napi_value jsObject);

std::vector<std::shared_ptr<Drawing::Typeface>> ExtractTypefacesFromArray(
    napi_env env, napi_value typefacesArray, uint32_t arrayLength);

size_t GetParamLen(napi_env env, napi_value param);

bool GetFontMetricsFromJS(napi_env env, napi_value argValue, Drawing::FontMetrics& fontMetrics);

bool GetNamePropertyFromJS(napi_env env, napi_value argValue, const std::string& str, napi_value& propertyValue);


void ScanShadowValue(napi_env env, napi_value allShadowValue, uint32_t arrayLength, TextStyle& textStyle);

void SetTextShadowProperty(napi_env env, napi_value argValue, TextStyle& textStyle);

bool SetStrutStyleFromJS(napi_env env, napi_value strutStyleValue, TypographyStyle& typographyStyle);

void SetRectStyleFromJS(napi_env env, napi_value argValue, RectStyle& rectStyle);

napi_value GetFontMetricsAndConvertToJsValue(napi_env env, Drawing::FontMetrics* metrics);

bool GetTextTabFromJS(napi_env env, napi_value argValue, TextTab& tab);

bool NapiValueTypeIsValid(napi_env env, napi_value argValue);

napi_value GetTypographicBoundsAndConvertToJsValue(napi_env env, float ascent,
    float descent, float leading, float width);

bool GetStartEndParams(napi_env env, napi_value arg, int64_t &start, int64_t &end);

bool SplitAbsolutePath(std::string& absolutePath);

std::shared_ptr<Global::Resource::ResourceManager> GetResourceManager(const std::string& bundleName,
    const std::string& moduleName);

NapiTextResult ProcessResource(ResourceInfo& info, std::function<NapiTextResult(std::string&)> pathCB,
    std::function<NapiTextResult(const void*, size_t)> fileCB);

bool ParseResourceType(napi_env env, napi_value value, ResourceInfo& info);

bool GetResourcePartData(napi_env env, ResourceInfo& info, napi_value paramsNApi, napi_value bundleNameNApi,
    napi_value moduleNameNApi);

bool ParseContextFilePath(napi_env env, napi_value* argv, sptr<FontPathResourceContext> context, size_t argvPathNum);

napi_status NewInstanceFromConstructor(
    napi_env env, napi_value constructor, const char* clsName, napi_value* obj);
} // namespace Rosen
} // namespace OHOS
#endif // OHOS_NAPI_COMMON_DECLS_H
