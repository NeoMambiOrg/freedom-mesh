// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.ble

actual class BleDriverFactory {
    actual fun createCentral(): BleCentralDriver = IosBleCentralDriver()
    actual fun createPeripheral(): BlePeripheralDriver = IosBlePeripheralDriver()
}
