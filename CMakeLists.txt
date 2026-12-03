cmake_minimum_required(VERSION 3.20)
project(jpegfp LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release)
endif()

# Скачиваем stb_image.h
set(STBI_DIR "${CMAKE_SOURCE_DIR}/third_party")
set(STBI_HEADER "${STBI_DIR}/stb_image.h")

file(DOWNLOAD
  "https://raw.githubusercontent.com/nothings/stb/master/stb_image.h"
  "${STBI_HEADER}"
  EXPECTED_HASH SHA256=dfc2aadda6295f67f677587773f25e5bf8c8ad427ed0db7c518525c91e72e020
  TLS_VERIFY ON
)

add_executable(jpegfp main.cpp)           # зависимостей нет: stb_image.h лежит рядом
if(MSVC)
  target_compile_options(jpegfp PRIVATE /W4 /utf-8)
else()
  target_compile_options(jpegfp PRIVATE -Wall -Wextra)
endif()
