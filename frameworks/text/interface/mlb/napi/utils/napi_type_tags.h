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

#ifndef ROSEN_TEXT_NAPI_TYPE_TAGS_H
#define ROSEN_TEXT_NAPI_TYPE_TAGS_H

#include "napi/native_node_api.h"

namespace OHOS {
namespace Rosen {
/**
 * @brief Type tags used by napi_wrap_s / napi_unwrap_s to bind a JS wrapper object to exactly one
 *        native class. Every native class exposed to JS must own a unique tag; unwrapping with a
 *        mismatched tag fails, which blocks "foreign this" type confusion.
 */
namespace NapiTypeTag {
extern const napi_type_tag kParagraph;
extern const napi_type_tag kParagraphBuilder;
extern const napi_type_tag kRun;
extern const napi_type_tag kTextLine;
extern const napi_type_tag kLineTypeset;
extern const napi_type_tag kFontCollection;
extern const napi_type_tag kFontDescriptor;
extern const napi_type_tag kTextStyle;
} // namespace NapiTypeTag
} // namespace Rosen
} // namespace OHOS

#endif // ROSEN_TEXT_NAPI_TYPE_TAGS_H
