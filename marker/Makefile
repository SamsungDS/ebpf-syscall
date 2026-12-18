# Build libstorage_overlay_marker.so for uprobe attach.
# No clang, no kernel headers — stock cc + shared library.

CC      ?= cc
CFLAGS  := -O0 -fno-inline -fPIC -Wall
LDFLAGS := -shared

BUILD_DIR ?= ./
TARGET := ${BUILD_DIR}/libstorage_overlay_marker.so

.PHONY: all clean
all: $(TARGET)

$(TARGET): marker.c
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $<

clean:
	rm -f $(TARGET)
