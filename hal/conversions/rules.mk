# Copyright (C) 2026 The Android Open Source Project
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#

# This file is only for the Trusty build system

LOCAL_DIR := $(GET_LOCAL_DIR)

MODULE := $(LOCAL_DIR)

MODULE_CRATE_NAME := kmr_hal_conversions

MODULE_SRCS := $(LOCAL_DIR)/src/lib.rs

MODULE_RUSTFLAGS += \
	--cfg 'feature="hal_v2"' \
	--cfg 'feature="hal_v3"' \
	--cfg 'feature="hal_v4"' \
	--cfg 'feature="hal_v5"' \
	--cfg 'feature="hal_v6"' \

MODULE_LIBRARY_DEPS += \
	$(call FIND_CRATE,log) \
	frameworks/native/libs/binder/trusty/rust \
	hardware/interfaces/security/keymint/aidl \
	hardware/interfaces/security/rkp/aidl \
	hardware/interfaces/security/secureclock/aidl \
	trusty/user/base/interface/shared_secret/aidl \
	trusty/user/base/lib/keymint-rust/wire \

include make/library.mk
