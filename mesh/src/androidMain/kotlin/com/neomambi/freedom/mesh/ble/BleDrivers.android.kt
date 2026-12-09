// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.ble

import com.neomambi.freedom.mesh.FreedomMesh

actual class BleDriverFactory {
    actual fun createCentral(): BleCentralDriver =
        AndroidBleCentralDriver(FreedomMesh.context)

    actual fun createPeripheral(): BlePeripheralDriver =
        AndroidBlePeripheralDriver(FreedomMesh.context)
}
