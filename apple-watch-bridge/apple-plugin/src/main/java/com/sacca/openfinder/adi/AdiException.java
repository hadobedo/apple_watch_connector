// SPDX-License-Identifier: GPL-2.0-only
// From sacca97/os-findmy-e d4d2a832baf47d1cf43d989879950ac2aec45f47; see mac-apple-proof/LICENSE.
package com.sacca.openfinder.adi;

/** The emulated CoreADI (or the emulator around it) failed. */
public class AdiException extends RuntimeException {
    public AdiException(String message) {
        super(message);
    }
}
