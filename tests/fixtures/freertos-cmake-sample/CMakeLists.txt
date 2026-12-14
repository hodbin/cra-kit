cmake_minimum_required(VERSION 3.20)
project(freertos_sample C)

# FreeRTOS kernel: git submodule (see .gitmodules).
add_library(freertos_kernel STATIC
  lib/FreeRTOS-Kernel/tasks.c
  lib/FreeRTOS-Kernel/portable/ThirdParty/GCC/Posix/port.c
)
target_include_directories(freertos_kernel PUBLIC
  lib/FreeRTOS-Kernel/include
  lib/FreeRTOS-Kernel/portable/ThirdParty/GCC/Posix
  src
)

# lwIP: sources copied into the repository.
add_library(lwip STATIC third_party/lwip/src/core/init.c)
target_include_directories(lwip PUBLIC third_party/lwip/src/include)

# Vendor driver delivered as source by the sensor supplier.
add_library(acme_sensor STATIC vendor/acme-sensor/acme_sensor.c)
target_include_directories(acme_sensor PUBLIC vendor/acme-sensor)

add_executable(firmware src/main.c)
target_link_libraries(firmware PRIVATE freertos_kernel lwip acme_sensor)
