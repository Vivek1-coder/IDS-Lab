#include <iostream>
#include "md5.hpp"

int main() {
    std::cout << md5("hello") << "\n";          
    std::cout << md5(std::string("")) << "\n";   
}
