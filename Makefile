CC ?= clang
CFLAGS ?= -Wall -Wextra -O2
BUILD_DIR := build

.PHONY: all clean

all: $(BUILD_DIR)/hfs_xattr_probe $(BUILD_DIR)/hfs_xattr_overflow_extent_alias_poc $(BUILD_DIR)/hfs_oldfile_prepare

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/hfs_xattr_probe: hfs_xattr_probe.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $@ $<

$(BUILD_DIR)/hfs_xattr_overflow_extent_alias_poc: hfs_xattr_overflow_extent_alias_poc.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $@ $<

$(BUILD_DIR)/hfs_oldfile_prepare: hfs_oldfile_prepare.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -rf $(BUILD_DIR)
