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

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iterator>
#include <stdexcept>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

// Linux host tests compile bodies from the current checkout with controlled GL/NAPI boundaries.
// Usage: <test> <webgl-module-directory> <c++-compiler> [include-directory ...]
// This preserves production algorithms without copying them into dependency fixtures.
namespace WebGLSecurityTest {
static std::string Read(const std::filesystem::path& path)
{
    std::ifstream stream(path);
    if (!stream) {
        throw std::runtime_error("Cannot read " + path.string());
    }
    std::string value((std::istreambuf_iterator<char>(stream)), std::istreambuf_iterator<char>());
    // Source checkouts may use CRLF; extraction markers use LF on every host.
    for (auto position = value.find('\r'); position != std::string::npos; position = value.find('\r', position)) {
        value.erase(position, 1);
    }
    return value;
}

static void Replace(std::string& source, const std::string& from, const std::string& to)
{
    size_t position = 0;
    while ((position = source.find(from, position)) != std::string::npos) {
        source.replace(position, from.size(), to);
        position += to.size();
    }
}

static std::string Extract(const std::string& source, const std::string& marker)
{
    auto start = source.find(marker);
    auto opening = source.find('{', start);
    if (start == std::string::npos || opening == std::string::npos) {
        throw std::runtime_error("Missing declaration: " + marker);
    }
    int depth = 0;
    for (size_t end = opening; end < source.size(); ++end) {
        depth += (source[end] == '{') - (source[end] == '}');
        if (depth == 0) {
            return source.substr(start, end - start + 1);
        }
    }
    throw std::runtime_error("Unclosed declaration: " + marker);
}

static int Run(const std::vector<std::string>& command)
{
    std::vector<char*> arguments;
    for (const auto& argument : command) {
        arguments.push_back(const_cast<char*>(argument.c_str()));
    }
    arguments.push_back(nullptr);
    pid_t child = fork();
    if (child == 0) {
        execvp(arguments.front(), arguments.data());
        std::perror("execvp");
        _exit(EXIT_FAILURE);
    }
    if (child < 0) {
        throw std::runtime_error("fork failed");
    }
    int status = 0;
    while (waitpid(child, &status, 0) < 0) {
        if (errno != EINTR) {
            throw std::runtime_error("waitpid failed");
        }
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}

class TemporaryDirectory {
public:
    TemporaryDirectory()
    {
        std::string pattern = (std::filesystem::temp_directory_path() / "webgl-security-XXXXXX").string();
        if (mkdtemp(pattern.data()) == nullptr) {
            throw std::runtime_error("mkdtemp failed");
        }
        path_ = pattern;
    }
    ~TemporaryDirectory()
    {
        std::error_code error;
        std::filesystem::remove_all(path_, error);
    }
    TemporaryDirectory(const TemporaryDirectory&) = delete;
    TemporaryDirectory& operator=(const TemporaryDirectory&) = delete;
    const std::filesystem::path& Path() const
    {
        return path_;
    }

private:
    std::filesystem::path path_;
};

static int RunHarness(const std::string& source, int argc, char** argv)
{
    TemporaryDirectory directory;
    auto input = directory.Path() / "regression.cpp";
    auto executable = directory.Path() / "regression";
    std::ofstream stream(input);
    stream << source;
    stream.close();
    if (!stream) {
        throw std::runtime_error("Cannot write test translation unit");
    }
    std::vector<std::string> command { argv[2], "-std=c++20", "-O1", "-g", "-fsanitize=address,undefined",
        "-fno-omit-frame-pointer" };
    constexpr int firstInclude = 3;
    for (int index = firstInclude; index < argc; ++index) {
        command.push_back("-I" + std::string(argv[index]));
    }
    command.insert(command.end(), { input.string(), "-o", executable.string() });
    if (Run(command) != EXIT_SUCCESS) {
        return EXIT_FAILURE;
    }
    if (setenv("ASAN_OPTIONS", "detect_leaks=1:halt_on_error=1", 1) != 0 ||
        setenv("UBSAN_OPTIONS", "halt_on_error=1:print_stacktrace=1", 1) != 0) {
        throw std::runtime_error("Cannot configure sanitizer checks");
    }
    return Run({ executable.string() });
}
} // namespace WebGLSecurityTest

#endif // WEBGL_SECURITY_TEST_SUPPORT_H
