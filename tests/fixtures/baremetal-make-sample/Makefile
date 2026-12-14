# Bare-metal STM32F4 firmware (stub). Third-party code is copied into the
# repository; its identity is declared in cra-components.yaml.
TARGET = firmware
CC = arm-none-eabi-gcc

C_SOURCES = \
  src/main.c \
  Drivers/STM32F4xx_HAL_Driver/Src/stm32f4xx_hal.c \
  Middlewares/tinyprintf/tinyprintf.c

C_INCLUDES = \
  -ISrc \
  -IDrivers/CMSIS/Core/Include \
  -IDrivers/STM32F4xx_HAL_Driver/Inc \
  -IMiddlewares/tinyprintf

OBJECTS = $(C_SOURCES:.c=.o)

$(TARGET).elf: $(OBJECTS)
	$(CC) $(OBJECTS) -o $@

%.o: %.c
	$(CC) $(C_INCLUDES) -c $< -o $@
