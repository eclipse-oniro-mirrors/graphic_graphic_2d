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

#ifndef WEBGL_SECURITY_TEST_SUPPORT_H
#define WEBGL_SECURITY_TEST_SUPPORT_H

#include <filesystem>
#include <string>

// Linux host tests compile bodies from the current checkout with controlled GL/NAPI boundaries.
// Link each test driver with security_test_support.cpp.
// Usage: <test> <webgl-module-directory> <c++-compiler> [include-directory ...]
namespace WebGLSecurityTest {
std::string Read(const std::filesystem::path& path);
void Replace(std::string& source, const std::string& from, const std::string& to);
std::string Extract(const std::string& source, const std::string& marker);
int RunHarness(const std::string& source, int argc, char** argv);
} // namespace WebGLSecurityTest

#endif // WEBGL_SECURITY_TEST_SUPPORT_H
