cmake_minimum_required(VERSION 3.10)
project(rssh LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(rssh
  src/main.cpp
  src/crypto.cpp
  src/net.cpp
  src/config.cpp
  src/control.cpp
  src/proto.cpp
  src/server.cpp
  src/client.cpp
  src/service.cpp
)

if(MSVC)
  target_compile_options(rssh PRIVATE /W3 /utf-8)
  target_link_libraries(rssh PRIVATE ws2_32 advapi32 bcrypt)
else()
  target_compile_options(rssh PRIVATE -Wall -Wextra)
  find_package(Threads REQUIRED)
  target_link_libraries(rssh PRIVATE Threads::Threads)
endif()

include(GNUInstallDirs)
install(TARGETS rssh RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
