#include <iostream>
#include "sha256.hpp"

int main() {
    std::cout << sha256("abc") << "\n";
    // Expected: ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad

    std::cout << sha256("") << "\n";
    // Expected: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855

    return 0;
}
