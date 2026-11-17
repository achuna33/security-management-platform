/* C++ 方言：std::cin 源 → 命名空间/类方法符号 → std::system 汇聚 */
#include <cstdlib>
#include <iostream>
#include <string>

namespace web {

class CommandRunner {
public:
    int run(const std::string &input) {
        return std::system(input.c_str());
    }
};

}  // namespace web

int main() {
    std::string name;
    std::cin >> name;
    web::CommandRunner runner;
    return runner.run(name);
}
