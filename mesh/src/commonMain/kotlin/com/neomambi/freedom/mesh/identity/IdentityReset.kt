// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.identity

import com.neomambi.freedom.mesh.platform.Logger
import kotlin.coroutines.cancellation.CancellationException

/**
 * Result of an identity reset: which stages did not confirm their deletion.
 */
data class IdentityResetOutcome(val failedStages: List<String>) {
    val isComplete: Boolean get() = failedStages.isEmpty()
}

/**
 * Runs the stages of an identity reset (keys, conversations, attachments,
 * contacts…) and only reports it complete if **every** stage confirms its data
 * was deleted.
 *
 * Like bitchat's panic wipe (iOS #1588, Android df0b1389): someone resetting
 * their identity to leave no trace needs to know whether it worked, and when in
 * doubt the natural answer is to repeat it. Therefore:
 *  - a failing stage does not stop the following ones (delete all that can be);
 *  - an exception counts as a failure and is not swallowed silently;
 *  - a stage returning `false` (could not verify the deletion) also fails.
 */
class IdentityReset(private val stages: List<Stage>) {

    /** A named stage; [wipe] returns `true` if it confirmed the deletion. */
    class Stage(val name: String, val wipe: suspend () -> Boolean)

    suspend fun run(): IdentityResetOutcome {
        val failed = mutableListOf<String>()
        for (stage in stages) {
            val confirmed = try {
                stage.wipe()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                Logger.warn(TAG, "stage ${stage.name} failed: ${e.message}")
                false
            }
            if (!confirmed) {
                Logger.warn(TAG, "stage ${stage.name} did not confirm the deletion")
                failed += stage.name
            }
        }
        return IdentityResetOutcome(failed)
    }

    private companion object {
        const val TAG = "IdentityReset"
    }
}
