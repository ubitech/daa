include(ExternalProject)

ExternalProject_Add(MBEDTLS
    URL https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-3.6.4/mbedtls-3.6.4.tar.bz2
    URL_HASH SHA256=ec35b18a6c593cf98c3e30db8b98ff93e8940a8c4e690e66b41dfc011d678110
    PREFIX ${CMAKE_BINARY_DIR}/deps/mbedtls
    CONFIGURE_COMMAND ""
    BUILD_COMMAND 
        ${CMAKE_COMMAND} -E chdir <SOURCE_DIR> make no_test
    INSTALL_COMMAND ""
    BUILD_IN_SOURCE 1
)

set(MBEDTLS_INCLUDE_PATH ${CMAKE_BINARY_DIR}/deps/mbedtls/src/MBEDTLS/include)
set(MBEDTLS_LIB_PATH ${CMAKE_BINARY_DIR}/deps/mbedtls/src/MBEDTLS/library)
