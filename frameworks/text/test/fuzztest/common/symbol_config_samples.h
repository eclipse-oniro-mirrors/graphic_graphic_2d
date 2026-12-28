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

// Symbol config JSON samples shared by the fuzzer and the unit tests.
// Three of them are taken from existing unit tests, so both sides consume the same inputs:
//   kValidMinimalJson   <- test/unittest/hm_symbol/custom_symbol_config_test.cpp:47
//   kValidWithLayers    <- test/unittest/symbol_resource/symbol_config_parser_test.cpp:25 (first grouping)
//   kTypeMismatchJson   <- test/unittest/symbol_resource/symbol_config_parser_test.cpp:161
// kSyntaxErrorJson is the only one written here: it is the minimal input that makes
// cJSON_ParseWithLength fail, which no other sample covers.

#ifndef TEXT_FUZZTEST_COMMON_SYMBOL_CONFIG_SAMPLES_H
#define TEXT_FUZZTEST_COMMON_SYMBOL_CONFIG_SAMPLES_H

namespace OHOS::Rosen::TextFuzz {

// One grouping with empty layers: enough to enter the deep parse path of ParseConfig.
inline constexpr char kValidMinimalJson[] = R"({
  "symbol_layers_grouping": [
    { "native_glyph_id": 1001, "symbol_glyph_id": 2001, "layers": [] }
  ]
})";

// One grouping with layers, render modes and animation settings: reaches ParseLayers,
// ParseRenderGroups and ParseAnimationSettings.
inline constexpr char kValidWithLayers[] = R"({
  "symbol_layers_grouping": [
    {
      "native_glyph_id": 1001,
      "symbol_glyph_id": 2001,
      "layers": [{ "components": [1, 2, 3] }, { "components": [4, 5] }],
      "render_modes": [{
        "mode": "monochrome",
        "render_groups": [{
          "group_indexes": [{ "layer_indexes": [0] }],
          "default_color": "#FF00FF",
          "fix_alpha": 0.5
        }]
      }],
      "animation_settings": [{
        "animation_types": ["scale"],
        "group_settings": [{ "animation_index": 2, "group_indexes": [{ "layer_indexes": [0] }] }]
      }]
    }
  ]
})";

// Valid JSON with a wrong field type: the parser reports failure after a successful cJSON parse.
inline constexpr char kTypeMismatchJson[] = R"({
  "test": [],
  "common_animations": {},
  "special_animations": {},
  "symbol_layers_grouping": {}
})";

// Not valid JSON at all: cJSON_ParseWithLength returns nullptr.
inline constexpr char kSyntaxErrorJson[] = R"({ this is not json })";

} // namespace OHOS::Rosen::TextFuzz

#endif // TEXT_FUZZTEST_COMMON_SYMBOL_CONFIG_SAMPLES_H
