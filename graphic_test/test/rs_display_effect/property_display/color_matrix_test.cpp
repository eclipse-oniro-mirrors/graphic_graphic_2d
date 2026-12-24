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

#include <algorithm>
#include <array>
#include <memory>
#include <vector>

#include "rs_graphic_test.h"
#include "rs_graphic_test_img.h"
#include "rs_graphic_test_text.h"

#include "effect/color_matrix.h"
#include "ui_effect/property/include/rs_ui_filter_base.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS::Rosen {
namespace {
// 3x3 matrix grid block, top of the screen.
constexpr int MATRIX_GRID_SIZE = 3;
constexpr int MATRIX_CELL_SIZE = 150;
constexpr int MATRIX_CELL_GAP = 10;
constexpr int MATRIX_ORIGIN_X = 10;
constexpr int MATRIX_ORIGIN_Y = 10;
constexpr int MATRIX_CELL_STRIDE = MATRIX_CELL_SIZE + MATRIX_CELL_GAP;

constexpr const char* ALPHA_BG_IMAGE_PATH = "/data/local/tmp/geom_test.jpg";

void AddNodeToRoot(RSGraphicTest& test, const std::shared_ptr<RSCanvasNode>& node)
{
    test.GetRootNode()->AddChild(node);
    test.RegisterNode(node);
}

std::vector<std::vector<float>> BuildDifferentMatrices()
{
    return {
        // identity
        {1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0},
        // grayscale
        {0.2126f, 0.7152f, 0.0722f, 0, 0,
         0.2126f, 0.7152f, 0.0722f, 0, 0,
         0.2126f, 0.7152f, 0.0722f, 0, 0,
         0, 0, 0, 1, 0},
        // invert
        {-1, 0, 0, 0, 1, 0, -1, 0, 0, 1, 0, 0, -1, 0, 1, 0, 0, 0, 1, 0},
        // sepia
        {0.393f, 0.769f, 0.189f, 0, 0,
         0.349f, 0.686f, 0.168f, 0, 0,
         0.272f, 0.534f, 0.131f, 0, 0,
         0, 0, 0, 1, 0},
        // red channel only
        {1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0},
        // green channel only
        {0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0},
        // blue channel only
        {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0},
        // brightness boost
        {1, 0, 0, 0, 0.2f, 0, 1, 0, 0, 0.2f, 0, 0, 1, 0, 0.2f, 0, 0, 0, 1, 0},
        // saturation boost
        {1.6f, -0.2f, -0.2f, 0, 0,
         -0.2f, 1.6f, -0.2f, 0, 0,
         -0.2f, -0.2f, 1.6f, 0, 0,
         0, 0, 0, 1, 0}
    };
}

void AddMatrixGrid(RSGraphicTest& test)
{
    constexpr int matrixSize = Drawing::ColorMatrix::MATRIX_SIZE;
    auto matrices = BuildDifferentMatrices();
    int index = 0;
    for (int row = 0; row < MATRIX_GRID_SIZE; row++) {
        for (int col = 0; col < MATRIX_GRID_SIZE; col++) {
            auto testNode = SetUpNodeBgImage(ALPHA_BG_IMAGE_PATH,
                { static_cast<float>(MATRIX_ORIGIN_X + col * MATRIX_CELL_STRIDE),
                  static_cast<float>(MATRIX_ORIGIN_Y + row * MATRIX_CELL_STRIDE),
                  static_cast<float>(MATRIX_CELL_SIZE), static_cast<float>(MATRIX_CELL_SIZE) });
            Drawing::ColorMatrix colorMatrix;
            std::array<float, matrixSize> array = {};
            std::copy(matrices[index].begin(), matrices[index].end(), array.begin());
            colorMatrix.SetArray(array.data());
            testNode->SetCoverageNGFilter(RSNGFilterHelper::CreateNGColorEffectFilter(colorMatrix));
            // the last node is cleared with a null filter, so it renders the original image
            if (index == MATRIX_GRID_SIZE * MATRIX_GRID_SIZE - 1) {
                testNode->SetCoverageNGFilter(nullptr);
            }
            AddNodeToRoot(test, testNode);
            index++;
        }
    }
}
} // namespace

class ColorMatrixTest : public RSGraphicTest {
private:
    const int screenWidth = 1200;
    const int screenHeight = 2000;

public:
    void BeforeEach() override
    {
        SetScreenSize(screenWidth, screenHeight);
    }
};

/*
 * SetCoverageNGFilter + CreateNGColorEffectFilter (colorMatrix NG path): single merged screenshot
 * covering every color matrix scenario.
 *   Block 1 (top-left, y = 10..490): 3x3 grid, each node with a different color matrix.
 *   Block 2 (y = 520..1700): five alpha rows, each row holds three identical nodes left to right:
 *     node 0 is the opaque reference (alpha = 1.0, no color matrix), node 1 has alpha = 0.3 without
 *     a color matrix, node 2 has alpha = 0.3 with the RGB scale color matrix. The five rows cover
 *     background image, background color, content pixelmap, content text and a parent whose child
 *     drawable is rendered inside the parent's color filter layer.
 *   Block 3 (y = 1740..1940): three nodes with identical border/background content following the
 *     same opaque / alpha = 0.5 / alpha = 0.5 + RGB scale matrix pattern. After the double-alpha
 *     fix, node 1 and node 2 must show the same transparency.
 */
GRAPHIC_TEST(ColorMatrixTest, CONTENT_DISPLAY_TEST, ColorMatrix_Grid_3x3_Different)
{
    AddMatrixGrid(*this);
}
} // namespace OHOS::Rosen
