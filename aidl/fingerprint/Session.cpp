/*
 * Copyright (C) 2024-2025 The LineageOS Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <thread>

#include "Legacy2Aidl.h"
#include "Session.h"

#include "CancellationSignal.h"

namespace aidl::android::hardware::biometrics::fingerprint {

void onClientDeath(void* cookie) {
    ALOGI("FingerprintService has died");
    Session* session = static_cast<Session*>(cookie);
    if (session && !session->isClosed()) {
        session->close();
        session->abort();
    }
}

Session::Session(fingerprint_device_t* device, UdfpsHandler* udfpsHandler, int userId,
                 std::shared_ptr<ISessionCallback> cb, LockoutTracker lockoutTracker)
    : mDevice(device),
      mLockoutTracker(lockoutTracker),
      mUserId(userId),
      mCb(cb),
      mUdfpsHandler(udfpsHandler) {
    mDeathRecipient = AIBinder_DeathRecipient_new(onClientDeath);

    auto path = std::format("/data/vendor_de/{}/fpdata/", userId);
    mDevice->set_active_group(mDevice, mUserId, path.c_str());
}

ndk::ScopedAStatus Session::generateChallenge() {
#ifndef IMPL_V2
    uint64_t challenge = mDevice->pre_enroll(mDevice);
    mCb->onChallengeGenerated(challenge);
#else
    uint64_t challenge = mDevice->generate_challenge(mDevice);
#endif
    ALOGI("generateChallenge: %ld", challenge);

    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::revokeChallenge(int64_t challenge) {
    ALOGI("revokeChallenge: %ld", challenge);

#ifndef IMPL_V2
    mDevice->post_enroll(mDevice);
    mCb->onChallengeRevoked(challenge);
#else
    mDevice->revoke_challenge(mDevice, challenge);
#endif

    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::enroll(const HardwareAuthToken& hat,
                                   std::shared_ptr<ICancellationSignal>* out) {
    hw_auth_token_t authToken;
    translate(hat, authToken);
#ifndef IMPL_V2
    int error = mDevice->enroll(mDevice, &authToken, mUserId, 60);
#else
    int error = mDevice->enroll(mDevice, &authToken);
#endif
    if (error) {
        ALOGE("enroll failed: %d", error);
        mCb->onError(Error::UNABLE_TO_PROCESS, error);
    }

    *out = SharedRefBase::make<CancellationSignal>(this);
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::authenticate(int64_t operationId,
                                         std::shared_ptr<ICancellationSignal>* out) {
    *out = SharedRefBase::make<CancellationSignal>(this);

    // The framework ends the operation on a lockout, without canceling it.
    if (checkSensorLockout()) {
        return ndk::ScopedAStatus::ok();
    }

#ifndef IMPL_V2
    int error = mDevice->authenticate(mDevice, operationId, mUserId);
#else
    int error = mDevice->authenticate(mDevice, operationId);
#endif
    if (error) {
        ALOGE("authenticate failed: %d", error);
        mCb->onError(Error::UNABLE_TO_PROCESS, error);
    }

    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::detectInteraction(std::shared_ptr<ICancellationSignal>* out) {
    ALOGD("Detect interaction is not supported");
    mCb->onError(Error::UNABLE_TO_PROCESS, 0 /* vendorCode */);

    *out = SharedRefBase::make<CancellationSignal>(this);
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::enumerateEnrollments() {
    int error = mDevice->enumerate(mDevice);
    if (error) {
        ALOGE("enumerate failed: %d", error);
    }

    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::removeEnrollments(const std::vector<int32_t>& enrollmentIds) {
    ALOGI("removeEnrollments, size: %zu", enrollmentIds.size());

#ifndef IMPL_V2
    for (int32_t fid : enrollmentIds) {
        int error = mDevice->remove(mDevice, mUserId, fid);
        if (error) {
            ALOGE("remove failed: %d", error);
        }
    }
#else
    std::vector<uint32_t> fids(enrollmentIds.begin(), enrollmentIds.end());
    int error = mDevice->remove(mDevice, fids.data(), static_cast<uint32_t>(fids.size()));
    if (error) {
        ALOGE("Failed to remove enrollments: %d", error);
    }
#endif
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::getAuthenticatorId() {
    uint64_t auth_id = mDevice->get_authenticator_id(mDevice);
    ALOGI("getAuthenticatorId: %ld", auth_id);
#ifndef IMPL_V2
    mCb->onAuthenticatorIdRetrieved(auth_id);
#endif
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::invalidateAuthenticatorId() {
#ifndef IMPL_V2
    uint64_t auth_id = mDevice->get_authenticator_id(mDevice);
    mCb->onAuthenticatorIdInvalidated(auth_id);
#else
    uint64_t auth_id = mDevice->invalidate_authenticator_id(mDevice);
#endif
    ALOGI("invalidateAuthenticatorId: %ld", auth_id);
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::resetLockout(const HardwareAuthToken& hat) {
#ifdef IMPL_V2
    hw_auth_token_t authToken;
    translate(hat, authToken);

    int resetResult = mDevice->reset_lockout(mDevice, &authToken);
    if (resetResult != 0) {
        ALOGE("Failed to reset lockout: %d", resetResult);
    }
#endif

    clearLockout(true);

    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::onPointerDown(int32_t /*pointerId*/, int32_t x, int32_t y, float minor,
                                          float major) {
    if (mUdfpsHandler) {
        mUdfpsHandler->onFingerDown(x, y, minor, major);
    }
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::onPointerUp(int32_t /*pointerId*/) {
    if (mUdfpsHandler) {
        mUdfpsHandler->onFingerUp();
    }

    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::onUiReady() {
    // TODO: stub

    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::authenticateWithContext(
        int64_t operationId, const common::OperationContext& /*context*/,
        std::shared_ptr<common::ICancellationSignal>* out) {
    return authenticate(operationId, out);
}

ndk::ScopedAStatus Session::enrollWithContext(const keymaster::HardwareAuthToken& hat,
                                              const common::OperationContext& /*context*/,
                                              std::shared_ptr<common::ICancellationSignal>* out) {
    return enroll(hat, out);
}

ndk::ScopedAStatus Session::detectInteractionWithContext(
        const common::OperationContext& /*context*/,
        std::shared_ptr<common::ICancellationSignal>* out) {
    return detectInteraction(out);
}

ndk::ScopedAStatus Session::onPointerDownWithContext(const PointerContext& context) {
    return onPointerDown(context.pointerId, context.x, context.y, context.minor, context.major);
}

ndk::ScopedAStatus Session::onPointerUpWithContext(const PointerContext& context) {
    return onPointerUp(context.pointerId);
}

ndk::ScopedAStatus Session::onContextChanged(const common::OperationContext& /*context*/) {
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::onPointerCancelWithContext(const PointerContext& /*context*/) {
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::setIgnoreDisplayTouches(bool /*shouldIgnore*/) {
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus Session::cancel() {
    std::lock_guard lock(mCancelMutex);
    int ret = cancelModule();

    if (ret == 0) {
        mLockoutPending = false;
        mCb->onError(Error::CANCELED, 0 /* vendorCode */);
        return ndk::ScopedAStatus::ok();
    }

    return ndk::ScopedAStatus::fromServiceSpecificError(ret);
}

// Stops whatever a client that died left running. The module would otherwise not
// start the operations of the next session. Must be called after close(), so that
// the cancellation isn't reported.
void Session::abort() {
    std::lock_guard lock(mCancelMutex);
    mLockoutPending = false;
    int ret = cancelModule();
    if (ret != 0) {
        ALOGE("Failed to cancel the operation of a dead client: %d", ret);
    }
}

// Must be called with mCancelMutex held, and never from notify(): modules may wait
// for the thread that notifies to finish.
int Session::cancelModule() {
    if (mUdfpsHandler) {
        mUdfpsHandler->cancel();
    }

    return mDevice->cancel(mDevice);
}

// On a lockout the framework considers the authentication finished, and goes on
// with its next operation without canceling it. The module however keeps waiting
// for a finger, and either doesn't start any other operation until then or
// ignores it. Stop it before reporting the lockout.
void Session::stopLockedOutAuthentication() {
    std::lock_guard lock(mCancelMutex);
    // The framework may have canceled the authentication in the meantime.
    if (!mLockoutPending) return;

    int ret = cancelModule();
    if (ret != 0) {
        ALOGE("Failed to cancel the locked out authentication: %d", ret);
    }
    mLockoutPending = false;

    if (mClosed) return;
    if (!checkSensorLockout()) {
        // The lockout was already reset, but the authentication is over anyway.
        mCb->onError(Error::CANCELED, 0 /* vendorCode */);
    }
}

ndk::ScopedAStatus Session::close() {
    mClosed = true;
    mCb->onSessionClosed();
    AIBinder_DeathRecipient_delete(mDeathRecipient);
    return ndk::ScopedAStatus::ok();
}

binder_status_t Session::linkToDeath(AIBinder* binder) {
    return AIBinder_linkToDeath(binder, mDeathRecipient, this);
}

bool Session::isClosed() {
    return mClosed;
}

// Translate from errors returned by traditional HAL (see fingerprint.h) to
// AIDL-compliant Error
Error Session::VendorErrorFilter(int32_t error, int32_t* vendorCode) {
    *vendorCode = 0;

    switch (error) {
        case FINGERPRINT_ERROR_HW_UNAVAILABLE:
            return Error::HW_UNAVAILABLE;
        case FINGERPRINT_ERROR_UNABLE_TO_PROCESS:
            return Error::UNABLE_TO_PROCESS;
        case FINGERPRINT_ERROR_TIMEOUT:
            return Error::TIMEOUT;
        case FINGERPRINT_ERROR_NO_SPACE:
            return Error::NO_SPACE;
        case FINGERPRINT_ERROR_CANCELED:
            return Error::CANCELED;
        case FINGERPRINT_ERROR_UNABLE_TO_REMOVE:
            return Error::UNABLE_TO_REMOVE;
        case FINGERPRINT_ERROR_LOCKOUT: {
            *vendorCode = FINGERPRINT_ERROR_LOCKOUT;
            return Error::VENDOR;
        }
        default:
            if (error >= FINGERPRINT_ERROR_VENDOR_BASE) {
                // vendor specific code.
                *vendorCode = error - FINGERPRINT_ERROR_VENDOR_BASE;
                return Error::VENDOR;
            }
    }
    ALOGE("Unknown error from fingerprint vendor library: %d", error);
    return Error::UNABLE_TO_PROCESS;
}

// Translate acquired messages returned by traditional HAL (see fingerprint.h)
// to AIDL-compliant AcquiredInfo
AcquiredInfo Session::VendorAcquiredFilter(int32_t info, int32_t* vendorCode) {
    *vendorCode = 0;

    switch (info) {
        case FINGERPRINT_ACQUIRED_GOOD:
            return AcquiredInfo::GOOD;
        case FINGERPRINT_ACQUIRED_PARTIAL:
            return AcquiredInfo::PARTIAL;
        case FINGERPRINT_ACQUIRED_INSUFFICIENT:
            return AcquiredInfo::INSUFFICIENT;
        case FINGERPRINT_ACQUIRED_IMAGER_DIRTY:
            return AcquiredInfo::SENSOR_DIRTY;
        case FINGERPRINT_ACQUIRED_TOO_SLOW:
            return AcquiredInfo::TOO_SLOW;
        case FINGERPRINT_ACQUIRED_TOO_FAST:
            return AcquiredInfo::TOO_FAST;
        default:
            if (info >= FINGERPRINT_ACQUIRED_VENDOR_BASE) {
                // vendor specific code.
                *vendorCode = info - FINGERPRINT_ACQUIRED_VENDOR_BASE;
                return AcquiredInfo::VENDOR;
            }
    }
    ALOGE("Unknown acquired message from fingerprint vendor library: %d", info);
    return AcquiredInfo::UNKNOWN;
}

bool Session::checkSensorLockout() {
    LockoutTracker::LockoutMode lockoutMode;
    int64_t timeLeft = 0;
    {
        std::lock_guard lock(mLockoutMutex);
        lockoutMode = mLockoutTracker.getMode();
        if (lockoutMode == LockoutTracker::LockoutMode::kPermanent) {
            abortLockoutTimerLocked();
        } else if (lockoutMode == LockoutTracker::LockoutMode::kTimed) {
            timeLeft = mLockoutTracker.getLockoutTimeLeft();
            if (!mIsLockoutTimerStarted) startLockoutTimerLocked(timeLeft);
        }
    }

    if (lockoutMode == LockoutTracker::LockoutMode::kPermanent) {
        ALOGE("Fail: lockout permanent");
        mCb->onLockoutPermanent();
        return true;
    }
    if (lockoutMode == LockoutTracker::LockoutMode::kTimed) {
        ALOGE("Fail: lockout timed: %ld", timeLeft);
        mCb->onLockoutTimed(timeLeft);
        return true;
    }
    return false;
}

void Session::clearLockout(bool clearAttemptCounter) {
    {
        std::lock_guard lock(mLockoutMutex);
        mLockoutTracker.reset(clearAttemptCounter);
        abortLockoutTimerLocked();
    }
    mCb->onLockoutCleared();
}

void Session::startLockoutTimerLocked(int64_t timeout) {
    mIsLockoutTimerStarted = true;
    std::thread([session = ref<Session>(), timeout, timerId = ++mLockoutTimerId]() {
        std::this_thread::sleep_for(std::chrono::milliseconds(timeout));
        session->lockoutTimerExpired(timerId);
    }).detach();
}

void Session::abortLockoutTimerLocked() {
    mIsLockoutTimerStarted = false;
    mLockoutTimerId++;
}

void Session::lockoutTimerExpired(uint32_t timerId) {
    {
        std::lock_guard lock(mLockoutMutex);
        // Aborted, and maybe replaced by a newer timer.
        if (timerId != mLockoutTimerId) return;
        mLockoutTracker.reset(false);
        abortLockoutTimerLocked();
    }
    // Also if the session was closed: the framework keeps the lockouts of the other
    // users, and doesn't end them by itself.
    mCb->onLockoutCleared();
}

void Session::notify(const fingerprint_msg_t* msg) {
    // const uint64_t devId = reinterpret_cast<uint64_t>(mDevice);
    // The authentication is over, even if the module still has to be stopped. The
    // framework gets the lockout instead of the cancellation or any other error.
    if (mLockoutPending &&
        (msg->type == FINGERPRINT_ACQUIRED || msg->type == FINGERPRINT_AUTHENTICATED ||
         msg->type == FINGERPRINT_ERROR)) {
        ALOGD("Locked out, ignoring message %d", msg->type);
        return;
    }

    switch (msg->type) {
        case FINGERPRINT_ERROR: {
            int32_t vendorCode = 0;
            Error result = VendorErrorFilter(msg->data.error, &vendorCode);
            ALOGD("onError(%hhd, %d)", result, vendorCode);
            mCb->onError(result, vendorCode);
        } break;
        case FINGERPRINT_ACQUIRED: {
            int32_t vendorCode = 0;
            AcquiredInfo result =
                    VendorAcquiredFilter(msg->data.acquired.acquired_info, &vendorCode);
            ALOGD("onAcquired(%hhd, %d)", result, vendorCode);
            if (mUdfpsHandler) {
                mUdfpsHandler->onAcquired(static_cast<int32_t>(result), vendorCode);
            }
            // don't process vendor messages further since frameworks try to disable
            // udfps display mode on vendor acquired messages but our sensors send a
            // vendor message during processing...
            if (result != AcquiredInfo::VENDOR) {
                mCb->onAcquired(result, vendorCode);
            }
        } break;
        case FINGERPRINT_TEMPLATE_ENROLLING: {
#ifndef IMPL_V2
            ALOGD("onEnrollResult(fid=%d, gid=%d, rem=%d)", msg->data.enroll.finger.fid,
                  msg->data.enroll.finger.gid, msg->data.enroll.samples_remaining);
#else
            ALOGD("onEnrollResult(fid=%d, rem=%d)", msg->data.enroll.finger.fid,
                  msg->data.enroll.samples_remaining);
#endif
            mCb->onEnrollmentProgress(msg->data.enroll.finger.fid,
                                      msg->data.enroll.samples_remaining);

        } break;
        case FINGERPRINT_TEMPLATE_REMOVED: {
#ifndef IMPL_V2
            ALOGD("onRemove(fid=%d, gid=%d, rem=%d)", msg->data.removed.finger.fid,
                  msg->data.removed.finger.gid, msg->data.removed.remaining_templates);
            std::vector<int> enrollments;
            enrollments.push_back(msg->data.removed.finger.fid);
            mCb->onEnrollmentsRemoved(enrollments);
#else
            std::vector<int32_t> enrollments;
            enrollments.reserve(NUM_FINGERS);
            for (unsigned int i = 0; i < NUM_FINGERS; i++) {
                int32_t fid = msg->data.removed.fingers[i].fid;
                if (!fid) break;
                ALOGD("onRemove(fid=%d)", fid);
                enrollments.push_back(fid);
            }
            mCb->onEnrollmentsRemoved(enrollments);
#endif
        } break;
        case FINGERPRINT_AUTHENTICATED: {
#ifndef IMPL_V2
            ALOGD("onAuthenticated(fid=%d, gid=%d)", msg->data.authenticated.finger.fid,
                  msg->data.authenticated.finger.gid);
#else
            ALOGD("onAuthenticated(fid=%d)", msg->data.authenticated.finger.fid);
#endif
            if (msg->data.authenticated.finger.fid != 0) {
                const hw_auth_token_t hat = msg->data.authenticated.hat;
                HardwareAuthToken authToken;
                translate(hat, authToken);

                if (mUdfpsHandler) {
                    mUdfpsHandler->onAuthenticationSucceeded();
                }
                mCb->onAuthenticationSucceeded(msg->data.authenticated.finger.fid, authToken);
                std::lock_guard lock(mLockoutMutex);
                mLockoutTracker.reset(true);
            } else {
                if (mUdfpsHandler) {
                    mUdfpsHandler->onAuthenticationFailed();
                }
                mCb->onAuthenticationFailed();

                bool lockedOut;
                {
                    std::lock_guard lock(mLockoutMutex);
                    mLockoutTracker.addFailedAttempt();
                    lockedOut = mLockoutTracker.getMode() != LockoutTracker::LockoutMode::kNone;
                }
                if (lockedOut) {
                    mLockoutPending = true;
                    std::thread([session = ref<Session>()] {
                        session->stopLockedOutAuthentication();
                    }).detach();
                }
            }
        } break;
        case FINGERPRINT_TEMPLATE_ENUMERATING: {
#ifndef IMPL_V2
            ALOGD("onEnumerate(fid=%d, gid=%d, rem=%d)", msg->data.enumerated.finger.fid,
                  msg->data.enumerated.finger.gid, msg->data.enumerated.remaining_templates);
            static std::vector<int> enrollments;
            enrollments.push_back(msg->data.enumerated.finger.fid);
            if (msg->data.enumerated.remaining_templates == 0) {
                mCb->onEnrollmentsEnumerated(enrollments);
                enrollments.clear();
            }
#else
            std::vector<int32_t> enrollments;
            enrollments.reserve(NUM_FINGERS);
            for (unsigned int i = 0; i < NUM_FINGERS; i++) {
                int32_t fid = msg->data.enumerated.fingers[i].fid;
                if (!fid) break;
                ALOGD("onEnumerate(fid=%d)", fid);
                enrollments.push_back(fid);
            }
            mCb->onEnrollmentsEnumerated(enrollments);
#endif
        } break;
#ifdef IMPL_V2
        case FINGERPRINT_CHALLENGE_GENERATED: {
            ALOGD("onChallengeGenerated(%lu)", msg->data.challenge.value);
            mCb->onChallengeGenerated(msg->data.challenge.value);
        } break;
        case FINGERPRINT_CHALLENGE_REVOKED: {
            ALOGD("onChallengeRevoked(%lu)", msg->data.challenge.value);
            mCb->onChallengeRevoked(msg->data.challenge.value);
        } break;
        case FINGERPRINT_AUTHENTICATOR_ID_RETRIEVED: {
            ALOGD("onAuthenticatorIdRetrieved(%lu)", msg->data.authenticator.id);
            mCb->onAuthenticatorIdRetrieved(msg->data.authenticator.id);
        } break;
        case FINGERPRINT_AUTHENTICATOR_ID_INVALIDATED: {
            ALOGD("onAuthenticatorIdInvalidated(%lu)", msg->data.authenticator.id);
            mCb->onAuthenticatorIdInvalidated(msg->data.authenticator.id);
        } break;
        case FINGERPRINT_RESET_LOCKOUT: {
            // Not a strong authentication, resetLockout() handles those by itself.
            if (mLockoutPending) break;
            ALOGD("onLockoutCleared");
            clearLockout(true);
        } break;
#endif
    }
}

}  // namespace aidl::android::hardware::biometrics::fingerprint
