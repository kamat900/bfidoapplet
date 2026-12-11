package com.bmc.fido2;

import javacard.framework.*;

/**
 * Added by MP: biometric (fingerprint) subsystem, extracted from FIDO2Applet.
 *
 * Owns all fingerprint state and the multi-round-trip sensor protocol with the MCU:
 * the applet emits an SC_BIO_* command and throws SW=0x91F0 (SW_BIO_SENSOR_CONTROL); the MCU performs
 * the sensor operation and replies with a fresh APDU CLA=0x80 INS=0xF1, which lands in
 * {@link #handleSensorResult(APDU)} and advances the state machine keyed by bioEnrollPhase.
 *
 * This class is deliberately kept in the same package as {@link FIDO2Applet}: it reaches back into the
 * applet (package-private members) for shared buffers, CBOR/APDU helpers and for re-dispatching the
 * command that was paused while the fingerprint was being read.
 */
final class BioManager {

    /** The owning applet - used for shared buffers, helpers and command re-dispatch. */
    private final FIDO2Applet applet;

    /** True if biometric (fingerprint) templates are enrolled on the device */
    private boolean bioEnrolled;

    BioManager(FIDO2Applet applet) {
        this.applet = applet;
        initBioEnrollment();
    }

    // ─────────────────────────────────────────────────────────────
    //  Bio Enrollment – Sensor control helper
    // ─────────────────────────────────────────────────────────────

    // ─────────────────────────────────────────────────────────────
    //  Bio Enrollment – Main command handler
    // ─────────────────────────────────────────────────────────────

    // Enrollment session state
    private boolean bioEnrollActive;
    private byte bioEnrollSamplesRemaining;
    private byte bioEnrollSampleIndex;
    private short bioEnrollPageId;
    private byte[] bioEnrollTemplateId;

    // Bio template persistent storage (mirrors bio_template_name_t in firmware ctap_bio_enrollment.c)
    private byte[] bioTemplateFriendlyName;
    private short bioTemplateFriendlyNameLen;
    /**
     * Enrollment phase tracking for multi-round-trip sensor control.
     * 0 = idle
     * 1 = waiting for GetEnrollImage result (capture)
     * 2 = waiting for GenChar result (template generation)
     * 3 = waiting for Search result (duplicate check)
     * 4 = waiting for RegModel result (merge templates)
     * 5 = waiting for StoreChar result (save to sensor flash)
     * 6 = waiting for DeleteChar result (remove enrollment)
     */
    private byte bioEnrollPhase;
    private static final byte BIO_PHASE_IDLE           = 0;
    private static final byte BIO_PHASE_CAPTURE        = 1;
    private static final byte BIO_PHASE_GENCHAR        = 2;
    private static final byte BIO_PHASE_SEARCH_DUP     = 3;
    private static final byte BIO_PHASE_REGMODEL       = 4;
    private static final byte BIO_PHASE_STORE          = 5;
    private static final byte BIO_PHASE_DELETE         = 6;

    // Phases 7..9 were the unauthenticated UV flow (capture, genchar, search pages 0..100); see 12/13.

    // Sensor validation phase (verify templates exist in sensor on getInfo)
    private static final byte BIO_PHASE_CHECK_ENROLLED = 10;

    // MACed UV (replaces UV_CAPTURE/GENCHAR/SEARCH, which trusted unauthenticated results and searched
    // pages 0..100, i.e. any finger stored on the sensor, not only this applet's page 10).
    private static final byte BIO_PHASE_UV_GET_KEY     = 12; // waiting for the MCU's K_bio (first UV only)
    private static final byte BIO_PHASE_UV_VERIFY      = 13; // waiting for the MACed VERIFY_RANGE result

    private static final short BIO_KEY_LEN = 32;
    private static final short BIO_NONCE_LEN = 16;
    private static final short BIO_MAC_LEN = 16;
    private static final short BIO_VERIFY_RESULT_LEN = (short) (5 + BIO_MAC_LEN); // matched page2 score2 mac16
    private static final byte BIO_VERIFY_TIMEOUT_S = 10;

    /** K_bio shared with this S-USB's MCU; set once by SC_BIO_GET_PAIRING_KEY, cleared by authenticatorReset. */
    private byte[] bioKey;
    private boolean bioPaired;
    /** Nonce of the pending VERIFY_RANGE. Persistent to spare RAM; single use is enforced by the transient
     *  armed flag bioUvArmed[0], which a power cycle or a consumed result clears. */
    private byte[] bioNonce;

    // Added by MP: clear any stale sensor template (page 10) at the start of a fresh enrollment,
    // so re-installing the applet (which wipes bioEnrolled) doesn't collide with a template still
    // physically stored in the sensor's own flash. Result advances to BIO_PHASE_CAPTURE.
    private static final byte BIO_PHASE_ENROLL_PREDELETE = 11;

    /**
     * Biometric UV verification state.
     * When makeCredential/getAssertion needs UV and bioEnrolled is true,
     * the applet drives a fingerprint verification flow via sensor control.
     * After successful verification, the pending command is re-executed.
     */
    private boolean bioUvVerified;
    private byte bioUvPendingCmd;
    private short bioUvPendingLc;

    // Added by MP: user presence vs user verification. A request that needs only presence (no
    // pinUvAuthParam, uv not requested, alwaysUv off) is satisfied by ANY captured finger: an
    // authenticated VERIFY_RANGE result with SW 9000 proves a finger touched the sensor even when it did
    // not match page 10. bioPresenceOnly records which kind of request is waiting for the sensor;
    // bioUpVerified is the one-shot "a finger touched" flag the re-dispatched command consumes (UP=1,
    // UV=0). Both are persistent to spare RAM and are cleared on SELECT/DESELECT like bioUvVerified.
    private boolean bioPresenceOnly;
    private boolean bioUpVerified;

    // Added by MP: built-in UV (fingerprint) retry tracking for the standards-compliant
    // getPinUvAuthTokenUsingUvWithPermissions / getUVRetries flow. Persistent (CTAP 2.1 §6.5.5.7):
    // uvRetries must survive a power cycle, otherwise unplugging the S-USB gave an attacker 5 fresh
    // attempts every time. Reset by a matching finger or by a correct PIN (resetUvRetries()).
    private static final byte BIO_UV_MAX_RETRIES = 5;
    private byte bioUvFails;
    /** [0] = a VERIFY_RANGE nonce is armed and may be consumed once (transient, CLEAR_ON_RESET). */
    private byte[] bioUvArmed;

    /**
     * Flag indicating that a reset command is pending after bio sensor
     * deletion completes. When applet.authenticatorReset() finds bioEnrolled==true,
     * it sends a sensor delete command and sets this flag. After the sensor
     * responds, handleBioSensorResult() re-dispatches the reset.
     */
    private boolean resetPendingAfterBioDelete;

    /**
     * Initialize bio enrollment resources (call from install)
     */
    private void initBioEnrollment() {
        bioEnrollTemplateId = new byte[2];
        bioEnrollActive = false;
        bioEnrollSamplesRemaining = 0;
        bioEnrollSampleIndex = 0;
        bioEnrollPageId = 10; // Fixed page ID for single-slot enrollment
        bioEnrollPhase = BIO_PHASE_IDLE;
        bioUvVerified = false;
        bioUvPendingCmd = 0;
        bioUvPendingLc = 0;
        bioEnrolled = false;
        bioTemplateFriendlyName = new byte[FIDOConstants.BIO_MAX_FRIENDLY_NAME_LEN];
        bioTemplateFriendlyNameLen = 0;
        // Added by MP: [0] = a VERIFY_RANGE nonce is armed and may be consumed once. The UV failure
        // count that used to live here is now the persistent bioUvFails (1 byte of RAM saved).
        bioUvArmed = JCSystem.makeTransientByteArray((short) 1, JCSystem.CLEAR_ON_RESET);
        bioUvFails = 0;
        bioPresenceOnly = false;
        bioUpVerified = false;
        bioKey = new byte[BIO_KEY_LEN];
        bioNonce = new byte[BIO_NONCE_LEN];
        bioPaired = false;
    }

    /**
     * Start biometric UV verification via sensor control protocol.
     * Saves the pending command state and requests a fingerprint capture
     * from the MCU sensor. The multi-round-trip flow continues in
     * handleBioSensorResult() through phases UV_GET_KEY (first UV only) → UV_VERIFY.
     *
     * On success, handleBioSensorResult re-dispatches the pending command
     * with bioUvVerified=true, so makeCredential/getAssertion proceeds with UV flag set.
     *
     * @param apdu Request/response object
     */
    private void startBioUvVerification(APDU apdu) {
        if (!bioPaired) {
            // First UV on this card: ask the MCU for K_bio. Only the MCU can answer (80 F1 from the host is
            // refused by the firmware, and the card is wired to the MCU), and the key is taken only once.
            bioEnrollPhase = BIO_PHASE_UV_GET_KEY;
            byte[] apduBuf = apdu.getBuffer();
            apduBuf[0] = FIDOConstants.SC_BIO_GET_PAIRING_KEY;
            apduBuf[1] = 0x00;
            apdu.setOutgoing();
            apdu.setOutgoingLength((short) 2);
            apdu.sendBytes((short) 0, (short) 2);
            ISOException.throwIt(FIDOConstants.SW_BIO_SENSOR_CONTROL);
        }
        sendVerifyRange(apdu);
    }

    /**
     * Asks the MCU for one capture + search on this applet's page only, with a fresh nonce. The answer is
     * trusted only if its HMAC under K_bio checks (handleBioSensorResult, BIO_PHASE_UV_VERIFY).
     * Request: [0x10][0x00][nonce16][start2][count2][timeout1].
     */
    private void sendVerifyRange(APDU apdu) {
        bioEnrollPhase = BIO_PHASE_UV_VERIFY;
        applet.bioRandomData(bioNonce, (short) 0, BIO_NONCE_LEN);
        bioUvArmed[0] = 1;

        byte[] apduBuf = apdu.getBuffer();
        apduBuf[0] = FIDOConstants.SC_BIO_VERIFY_RANGE;
        apduBuf[1] = 0x00;
        Util.arrayCopyNonAtomic(bioNonce, (short) 0, apduBuf, (short) 2, BIO_NONCE_LEN);
        Util.setShort(apduBuf, (short) 18, bioEnrollPageId); // start page = this applet's page (10)
        Util.setShort(apduBuf, (short) 20, (short) 1);       // count = 1
        apduBuf[22] = BIO_VERIFY_TIMEOUT_S;
        apdu.setOutgoing();
        apdu.setOutgoingLength((short) 23);
        apdu.sendBytes((short) 0, (short) 23);
        ISOException.throwIt(FIDOConstants.SW_BIO_SENSOR_CONTROL);
    }

    /** verifyRangeResult(): the finger matched this applet's page; the pending command may run with UV. */
    private static final byte UV_RESULT_MATCH = 0;
    /** Authenticated SW 9000 with matched=0: a finger WAS captured but it is not the enrolled one.
     *  User presence, not verification. Counts as a failed UV attempt while a finger is enrolled. */
    private static final byte UV_RESULT_NO_MATCH = 1;
    /** Authenticated "nothing to judge": timeout, no finger, poor image, sensor error, host cancel.
     *  Not counted (CTAP 2.1 §6.5.5.7 decrements uvRetries on a real mismatch only). */
    private static final byte UV_RESULT_NO_SAMPLE = 2;
    /** Not armed, not paired, truncated, or an authenticated but inconsistent result. Never presence;
     *  counts as a failed attempt for a UV-required request (as before). */
    private static final byte UV_RESULT_INVALID = 3;
    /** Added by MP: the HMAC under K_bio does not verify. Either a forged result or the MCU now holds a
     *  different K_bio (the S-USB factory reset erases it): the key is forgotten, see BIO_PHASE_UV_VERIFY. */
    private static final byte UV_RESULT_BAD_MAC = 4;
    /** Added by MP: the MCU answered SW 6F08 (not paired) without a result: it has no K_bio any more. */
    private static final byte UV_RESULT_NOT_PAIRED = 5;

    /**
     * Checks a VERIFY_RANGE result in the APDU buffer:
     * HMAC-SHA256(K_bio, "SUSB-BIO-V1" | 0x10 | nonce16 | start2 | count2 | sensorSW2 | result5)[0..16]
     * must equal the MAC that follows result5 (result5 = matched1 page2 score2).
     * Consumes the nonce whatever the outcome.
     *
     * @return one of the UV_RESULT_* codes
     */
    private byte verifyRangeResult(APDU apdu, short sensorSW, short dataLen) {
        final boolean armed = bioUvArmed[0] != 0;
        bioUvArmed[0] = 0;
        if (!armed || !bioPaired || dataLen < BIO_VERIFY_RESULT_LEN) {
            Util.arrayFillNonAtomic(bioNonce, (short) 0, BIO_NONCE_LEN, (byte) 0);
            // Added by MP: "not paired" from the MCU itself (no result data to authenticate)
            if (armed && bioPaired && sensorSW == (short) 0x6F08) {
                return UV_RESULT_NOT_PAIRED;
            }
            return UV_RESULT_INVALID;
        }
        byte[] apduBytes = apdu.getBuffer();
        short cdata = apdu.getOffsetCdata();

        applet.bufferManager.clear();
        applet.bufferManager.initializeAPDU(apdu);
        final short scratchAmt = 96; // msg 0..38 | hmac 48..79 | received mac 80..95
        short handle = applet.bufferManager.allocate(apdu, scratchAmt,
                (byte) (BufferManager.MEMORY_BUFFER | BufferManager.FLASH));
        byte[] buf = applet.bufferManager.getBufferForHandle(apdu, handle);
        short off = applet.bufferManager.getOffsetForHandle(handle);

        short m = off;
        m = Util.arrayCopyNonAtomic(FIDOConstants.SC_BIO_MAC_LABEL, (short) 0, buf, m,
                (short) FIDOConstants.SC_BIO_MAC_LABEL.length);
        buf[m++] = FIDOConstants.SC_BIO_VERIFY_RANGE;
        m = Util.arrayCopyNonAtomic(bioNonce, (short) 0, buf, m, BIO_NONCE_LEN);
        m = Util.setShort(buf, m, bioEnrollPageId);
        m = Util.setShort(buf, m, (short) 1);
        m = Util.setShort(buf, m, sensorSW);
        m = Util.arrayCopyNonAtomic(apduBytes, cdata, buf, m, (short) 5);
        Util.arrayCopyNonAtomic(apduBytes, (short) (cdata + 5), buf, (short) (off + 80), BIO_MAC_LEN);

        applet.hmacSha256(apdu, bioKey, (short) 0, buf, off, (short) (m - off), buf, (short) (off + 48));

        byte diff = 0;
        for (short i = 0; i < BIO_MAC_LEN; i++) {
            diff |= (byte) (buf[(short) (off + 48 + i)] ^ buf[(short) (off + 80 + i)]);
        }
        Util.arrayFillNonAtomic(buf, off, scratchAmt, (byte) 0);
        applet.bufferManager.release(apdu, handle, scratchAmt);
        Util.arrayFillNonAtomic(bioNonce, (short) 0, BIO_NONCE_LEN, (byte) 0);

        if (diff != 0) {
            return UV_RESULT_BAD_MAC;
        }
        final byte matched = apduBytes[cdata];
        if (sensorSW == (short) 0x9000) {
            if (matched == 0x01 && Util.getShort(apduBytes, (short) (cdata + 1)) == bioEnrollPageId) {
                return UV_RESULT_MATCH;
            }
            // Added by MP: a finger was captured and searched, it just is not ours (or nothing is
            // enrolled at all): user presence without verification.
            return matched == 0x00 ? UV_RESULT_NO_MATCH : UV_RESULT_INVALID;
        }
        if (matched == 0x00
                && (sensorSW == (short) 0x6F01 || sensorSW == (short) 0x6F02
                    || sensorSW == (short) 0x6F03 || sensorSW == (short) 0x6F05)) {
            return UV_RESULT_NO_SAMPLE;
        }
        return UV_RESULT_INVALID;
    }


    /**
     * Handles authenticatorBioEnrollment (0x09) CTAP2.1 command.
     *
     * The applet maintains CTAP2 protocol state (PIN token verification,
     * enrollment session) while delegating physical fingerprint sensor
     * operations to the MCU via proprietary APDUs.
     *
     * @param apdu      Request/response object
     * @param reqBuffer Buffer containing incoming request
     * @param lc        Length of incoming request
     */
    private void bioEnrollmentSubcommand(APDU apdu, byte[] reqBuffer, short lc) {
        short readIdx = (short) 1; // Skip cmd byte

        if (lc < 2) {
            applet.sendErrorByte(apdu, FIDOConstants.CTAP2_ERR_MISSING_PARAMETER);
            return;
        }

        byte mapEntryCount = (byte)applet.getMapEntryCount(apdu, reqBuffer[readIdx]);
        readIdx++;

        // Parse request parameters
        byte subCommand = 0;
        boolean hasSubCommand = false;
        boolean hasModality = false;
        byte modality = 0;
        boolean getModality = false;
        byte pinProtocol = 0;
        boolean hasPinProtocol = false;
        short pinAuthIdx = -1;
        short pinAuthLen = 0;
        short subCmdParamsIdx = -1;
        short subCmdParamsLen = 0;

        for (short i = 0; i < mapEntryCount; i++) {
            if (readIdx >= lc) {
                applet.sendErrorByte(apdu, FIDOConstants.CTAP2_ERR_INVALID_CBOR);
                return;
            }

            byte key = reqBuffer[readIdx++];

            switch (key) {
                case FIDOConstants.BIO_REQ_MODALITY: // 0x01 modality
                    modality = reqBuffer[readIdx++];
                    hasModality = true;
                    break;
                case FIDOConstants.BIO_REQ_SUBCOMMAND: // 0x02 subCommand
                    subCommand = reqBuffer[readIdx++];
                    hasSubCommand = true;
                    break;
                case FIDOConstants.BIO_REQ_SUB_COMMAND_PARAMS: // 0x03 subCommandParams
                    // Store offset and skip CBOR data
                    subCmdParamsIdx = readIdx;
                    readIdx = applet.consumeAnyEntity(apdu, reqBuffer, readIdx, lc);
                    subCmdParamsLen = (short)(readIdx - subCmdParamsIdx);
                    break;
                case FIDOConstants.BIO_REQ_PIN_UV_AUTH_PROTOCOL: // 0x04 pinUvAuthProtocol
                    pinProtocol = reqBuffer[readIdx++];
                    hasPinProtocol = true;
                    break;
                case FIDOConstants.BIO_REQ_PIN_UV_AUTH_PARAM: // 0x05 pinUvAuthParam
                    if ((reqBuffer[readIdx] & 0xE0) == 0x40 || (reqBuffer[readIdx] & 0xE0) == 0x50) {
                        // Byte string
                        pinAuthIdx = readIdx;
                        readIdx = applet.consumeAnyEntity(apdu, reqBuffer, readIdx, lc);
                        pinAuthLen = (short)(readIdx - pinAuthIdx);
                    } else {
                        readIdx = applet.consumeAnyEntity(apdu, reqBuffer, readIdx, lc);
                    }
                    break;
                case FIDOConstants.BIO_REQ_GET_MODALITY: // 0x06 getModality
                    if (reqBuffer[readIdx] == (byte) 0xF5) { // CBOR true
                        getModality = true;
                    }
                    readIdx++;
                    break;
                default:
                    // Skip unknown keys
                    readIdx = applet.consumeAnyEntity(apdu, reqBuffer, readIdx, lc);
                    break;
            }
        }

        // Handle getModality (no PIN auth required)
        if (getModality) {
            bioSendModalityResponse(apdu);
            return;
        }

        if (!hasSubCommand) {
            applet.sendErrorByte(apdu, FIDOConstants.CTAP2_ERR_MISSING_PARAMETER);
            return;
        }

        // getFingerprintSensorInfo: no PIN auth required
        if (subCommand == FIDOConstants.BIO_ENROLL_GET_SENSOR_INFO) {
            bioSendSensorInfoResponse(apdu);
            return;
        }

        // All other subcommands require pinUvAuth with be permission
        if (!hasPinProtocol || pinAuthIdx < 0) {
            applet.sendErrorByte(apdu, FIDOConstants.CTAP2_ERR_PIN_AUTH_INVALID);
            return;
        }

        applet.checkPinProtocolSupported(apdu, pinProtocol);

        // Added by MP: actually verify pinUvAuthParam (previously only its presence was required).
        // Per CTAP2.1, the token must carry the "be" (bioEnrollment) permission, and pinUvAuthParam
        // must authenticate the message: modality || subCommand || subCommandParams.
        if ((applet.transientStorage.getPinPermissions() & FIDOConstants.PERM_BIO_ENROLLMENT) == 0x00) {
            // Token lacks the bioEnrollment permission
            applet.sendErrorByte(apdu, FIDOConstants.CTAP2_ERR_PIN_AUTH_INVALID);
        }

        // Locate the raw pinUvAuthParam bytes, skipping the CBOR byte-string header
        short pinAuthDataIdx;
        if (reqBuffer[pinAuthIdx] == 0x58) { // one-byte length form (e.g. protocol 2: 0x58 0x20 ..)
            pinAuthDataIdx = (short)(pinAuthIdx + 2);
        } else { // in-place length form 0x4X (e.g. protocol 1: 0x50 ..)
            pinAuthDataIdx = (short)(pinAuthIdx + 1);
        }

        // Assemble the verification message into scratch: modality || subCommand || subCommandParams
        final short bioMsgLen = (short)(2 + (subCmdParamsIdx == -1 ? 0 : subCmdParamsLen));
        final short bioMsgHandle = applet.bufferManager.allocate(apdu, bioMsgLen, BufferManager.ANYWHERE);
        final short bioMsgOff = applet.bufferManager.getOffsetForHandle(bioMsgHandle);
        final byte[] bioMsgBuf = applet.bufferManager.getBufferForHandle(apdu, bioMsgHandle);
        bioMsgBuf[bioMsgOff] = modality;
        bioMsgBuf[(short)(bioMsgOff + 1)] = subCommand;
        if (subCmdParamsIdx != -1 && subCmdParamsLen > 0) {
            Util.arrayCopyNonAtomic(reqBuffer, subCmdParamsIdx,
                    bioMsgBuf, (short)(bioMsgOff + 2), subCmdParamsLen);
        }

        // Verify. Do NOT invalidate the token: a single enrollment spans enrollBegin + repeated
        // enrollCaptureNext commands, all sharing the same token.
        applet.checkPinToken(apdu, bioMsgBuf, bioMsgOff, bioMsgLen,
                reqBuffer, pinAuthDataIdx, pinProtocol, false);
        applet.bufferManager.release(apdu, bioMsgHandle, bioMsgLen);

        // Dispatch sub-command
        switch (subCommand) {
            case FIDOConstants.BIO_ENROLL_BEGIN:
                bioEnrollBeginWithSensor(apdu);
                break;
            case FIDOConstants.BIO_ENROLL_CAPTURE_NEXT:
                bioEnrollCaptureNextWithSensor(apdu);
                break;
            case FIDOConstants.BIO_ENROLL_CANCEL:
                bioEnrollActive = false;
                // Empty success response
                applet.bufferMem[0] = FIDOConstants.CTAP2_OK;
                applet.doSendResponse(apdu, (short) 1);
                break;
            case FIDOConstants.BIO_ENROLL_ENUMERATE:
                bioEnumerateEnrollments(apdu);
                break;
            case FIDOConstants.BIO_ENROLL_SET_NAME:
                bioSetFriendlyName(apdu, reqBuffer, subCmdParamsIdx, subCmdParamsLen, lc);
                break;
            case FIDOConstants.BIO_ENROLL_REMOVE:
                bioRemoveEnrollment(apdu, reqBuffer, subCmdParamsIdx, subCmdParamsLen);
                break;
            default:
                applet.sendErrorByte(apdu, FIDOConstants.CTAP2_ERR_INVALID_SUBCOMMAND);
                break;
        }
    }

    /**
     * Send getModality response
     */
    private void bioSendModalityResponse(APDU apdu) {
        byte[] buffer = applet.bufferMem;
        short offset = 0;

        buffer[offset++] = FIDOConstants.CTAP2_OK;
        buffer[offset++] = (byte) 0xA1; // map(1)
        buffer[offset++] = FIDOConstants.BIO_RESP_MODALITY;
        buffer[offset++] = FIDOConstants.BIO_MODALITY_FINGERPRINT;

        applet.doSendResponse(apdu, offset);
    }

    /**
     * Send getFingerprintSensorInfo response (via MCU sensor query)
     */
    private void bioSendSensorInfoResponse(APDU apdu) {
        byte[] buffer = applet.bufferMem;
        short offset = 0;

        buffer[offset++] = FIDOConstants.CTAP2_OK;
        buffer[offset++] = (byte) 0xA3; // map(3)

        // fingerprintKind: touch (0x01)
        buffer[offset++] = FIDOConstants.BIO_RESP_FINGERPRINT_KIND;
        buffer[offset++] = FIDOConstants.BIO_FINGERPRINT_KIND_TOUCH;

        // maxCaptureSamplesReqd
        buffer[offset++] = FIDOConstants.BIO_RESP_MAX_SAMPLES;
        buffer[offset++] = FIDOConstants.BIO_SAMPLES_REQUIRED;

        // maxTemplateFriendlyName
        buffer[offset++] = 0x08; // key for maxTemplateFriendlyName
        buffer[offset++] = (byte) 0x18; // CBOR uint (1-byte follows)
        buffer[offset++] = FIDOConstants.BIO_MAX_FRIENDLY_NAME_LEN;

        applet.doSendResponse(apdu, offset);
    }

    /**
     * enrollBegin: Start enrollment, capture first sample via MCU sensor.
     *
     * This method sends sensor control requests to the MCU by returning
     * SW=0x91F0. The MCU executes the sensor operation and sends back the
     * result as a new APDU with INS=0xF1. The process() dispatcher detects
     * INS=0xF1 and stores the result.
     *
     * Since JavaCard cannot do multi-round-trip within a single APDU exchange
     * using ISOException, the enrollment flow works differently:
     *
     * Instead of requesting sensor operations inline, the applet returns
     * SW=0x91F0 with the sensor command in the response body. The MCU intercepts
     * this, executes the command, and sends the result back as a new APDU.
     * This process repeats until the applet returns a final SW=0x9000 response.
     */
    private void bioEnrollBeginWithSensor(APDU apdu) {
        // Single-slot: if already enrolled, must remove first.
        // Added by MP: CTAP 2.1 §6.7.2 names the error for a full fingerprint store FP_DATABASE_FULL
        // (0x41); KEY_STORE_FULL is for discoverable credentials.
        if (bioEnrolled) {
            applet.sendErrorByte(apdu, FIDOConstants.CTAP2_ERR_FP_DATABASE_FULL);
            return;
        }
        // Start enrollment session with fixed page ID
        bioEnrollActive = true;
        bioEnrollPageId = 10;
        bioEnrollTemplateId[0] = (byte)(bioEnrollPageId >> 8);
        bioEnrollTemplateId[1] = (byte)(bioEnrollPageId & 0xFF);
        bioEnrollSamplesRemaining = FIDOConstants.BIO_SAMPLES_REQUIRED;
        bioEnrollSampleIndex = 1;

        // Added by MP: pre-delete the (single) sensor slot before capturing, so a stale template
        // left in the sensor from a previous applet installation cannot trigger a false duplicate
        // during SEARCH_DUP. Enrolling into the single slot is an overwrite by design. The delete
        // result is ignored (the slot may already be empty) — see BIO_PHASE_ENROLL_PREDELETE.
        bioEnrollPhase = BIO_PHASE_ENROLL_PREDELETE;
        byte[] apduBuf = apdu.getBuffer();
        apduBuf[0] = FIDOConstants.SC_BIO_DELETE_TEMPLATE;
        apduBuf[1] = 0x00;
        // Data: [start_page_hi] [start_page_lo] [count_hi] [count_lo]
        apduBuf[2] = (byte)(bioEnrollPageId >> 8);
        apduBuf[3] = (byte)(bioEnrollPageId & 0xFF);
        apduBuf[4] = 0x00;
        apduBuf[5] = 0x01;
        apdu.setOutgoing();
        apdu.setOutgoingLength((short) 6);
        apdu.sendBytes((short) 0, (short) 6);
        ISOException.throwIt(FIDOConstants.SW_BIO_SENSOR_CONTROL);
    }

    /**
     * Handle sensor result APDU from MCU (INS=0xF1).
     * Dispatches to the appropriate enrollment phase handler based on bioEnrollPhase.
     *
     * State machine:
     *   CAPTURE  → (success) → send GenChar     → phase=GENCHAR
     *   GENCHAR  → (success) → send Search      → phase=SEARCH_DUP
     *   SEARCH   → (no dup)  → sample++
     *              if samples_remaining>0        → send enroll response (more samples)
     *              if samples_remaining==0       → send RegModel  → phase=REGMODEL
     *   REGMODEL → (success) → send StoreChar   → phase=STORE
     *   STORE    → (success) → enrollment done!  → send final response
     *   DELETE   → (any)     → send delete result
     */
    private void handleBioSensorResult(APDU apdu) {
        byte[] apduBytes = apdu.getBuffer();

        // P1:P2 = sensor operation status word from MCU
        short sensorSW = Util.getShort(apduBytes, ISO7816.OFFSET_P1);
        short amtRead = apdu.setIncomingAndReceive();
        short dataLen = apdu.getIncomingLength();

        switch (bioEnrollPhase) {

            case BIO_PHASE_ENROLL_PREDELETE:
                // Added by MP: result of the pre-enrollment slot clear. Ignore the status (the slot
                // may legitimately have been empty) and proceed to capture the first sample.
                bioEnrollPhase = BIO_PHASE_CAPTURE;
                apduBytes[0] = FIDOConstants.SC_BIO_GET_ENROLL_IMAGE;
                apduBytes[1] = 0x00;
                apdu.setOutgoing();
                apdu.setOutgoingLength((short) 2);
                apdu.sendBytes((short) 0, (short) 2);
                ISOException.throwIt(FIDOConstants.SW_BIO_SENSOR_CONTROL);
                break;

            case BIO_PHASE_CAPTURE:
                // Result of GetEnrollImage
                if (sensorSW != (short) 0x9000) {
                    byte status = mapSensorSWToSampleStatus(sensorSW);
                    bioEnrollPhase = BIO_PHASE_IDLE;
                    bioSendEnrollResponse(apdu, status);
                    return;
                }
                // Image captured → request GenChar
                bioEnrollPhase = BIO_PHASE_GENCHAR;
                apduBytes[0] = FIDOConstants.SC_BIO_GENERATE_TEMPLATE;
                apduBytes[1] = bioEnrollSampleIndex; // P2 = buffer_id
                apdu.setOutgoing();
                apdu.setOutgoingLength((short) 2);
                apdu.sendBytes((short) 0, (short) 2);
                ISOException.throwIt(FIDOConstants.SW_BIO_SENSOR_CONTROL);
                break;

            case BIO_PHASE_GENCHAR:
                // Result of GenChar
                if (sensorSW != (short) 0x9000) {
                    byte status = mapSensorSWToSampleStatus(sensorSW);
                    bioEnrollPhase = BIO_PHASE_IDLE;
                    bioSendEnrollResponse(apdu, status);
                    return;
                }
                // GenChar succeeded → duplicate check via Search
                bioEnrollPhase = BIO_PHASE_SEARCH_DUP;
                apduBytes[0] = FIDOConstants.SC_BIO_SEARCH_FINGER;
                apduBytes[1] = 0x00;
                // Data: [buffer_id] [start_page_hi] [start_page_lo] [page_count_hi] [page_count_lo]
                apduBytes[2] = bioEnrollSampleIndex;
                apduBytes[3] = 0x00;
                apduBytes[4] = 0x0A; // start_page = 10
                apduBytes[5] = 0x00;
                apduBytes[6] = 0x0A; // page_count = 10
                apdu.setOutgoing();
                apdu.setOutgoingLength((short) 7);
                apdu.sendBytes((short) 0, (short) 7);
                ISOException.throwIt(FIDOConstants.SW_BIO_SENSOR_CONTROL);
                break;

            case BIO_PHASE_SEARCH_DUP:
                // Result of Search (duplicate check)
                // If search found match (sensorSW=0x9000 and data[0]=0x01) → duplicate
                if (sensorSW == (short) 0x9000 && dataLen >= 1
                    && apduBytes[apdu.getOffsetCdata()] == 0x01) {
                    // Added by MP: CTAP 2.1 §6.7 - a duplicate sample is only a sample status
                    // (lastEnrollSampleStatus = duplicate); the enrollment stays active, the platform
                    // asks for another enrollCaptureNextSample with the same templateId. Ending the
                    // session here made the next captureNext fail with NOT_ALLOWED.
                    bioEnrollPhase = BIO_PHASE_IDLE;
                    bioSendEnrollResponse(apdu, FIDOConstants.BIO_SAMPLE_EXISTS);
                    return;
                }
                // No duplicate → sample captured successfully
                bioEnrollSampleIndex++;
                bioEnrollSamplesRemaining--;

                if (bioEnrollSamplesRemaining == 0) {
                    // All samples captured → merge templates
                    bioEnrollPhase = BIO_PHASE_REGMODEL;
                    apduBytes[0] = FIDOConstants.SC_BIO_REG_MODEL;
                    apduBytes[1] = 0x00;
                    apdu.setOutgoing();
                    apdu.setOutgoingLength((short) 2);
                    apdu.sendBytes((short) 0, (short) 2);
                    ISOException.throwIt(FIDOConstants.SW_BIO_SENSOR_CONTROL);
                } else {
                    // More samples needed → return intermediate response
                    bioEnrollPhase = BIO_PHASE_IDLE;
                    bioSendEnrollResponse(apdu, FIDOConstants.BIO_SAMPLE_GOOD);
                }
                break;

            case BIO_PHASE_REGMODEL:
                // Result of RegModel (template merge)
                if (sensorSW != (short) 0x9000) {
                    bioEnrollActive = false;
                    bioEnrollPhase = BIO_PHASE_IDLE;
                    applet.sendErrorByte(apdu, FIDOConstants.CTAP2_ERR_OPERATION_DENIED);
                    return;
                }
                // Merge succeeded → store template
                bioEnrollPhase = BIO_PHASE_STORE;
                apduBytes[0] = FIDOConstants.SC_BIO_STORE_TEMPLATE;
                apduBytes[1] = 0x01; // buffer_id = 1
                apduBytes[2] = (byte)(bioEnrollPageId >> 8);
                apduBytes[3] = (byte)(bioEnrollPageId & 0xFF);
                apdu.setOutgoing();
                apdu.setOutgoingLength((short) 4);
                apdu.sendBytes((short) 0, (short) 4);
                ISOException.throwIt(FIDOConstants.SW_BIO_SENSOR_CONTROL);
                break;

            case BIO_PHASE_STORE:
                // Result of StoreChar (template stored to sensor flash)
                bioEnrollActive = false;
                bioEnrollPhase = BIO_PHASE_IDLE;
                if (sensorSW != (short) 0x9000) {
                    applet.sendErrorByte(apdu, FIDOConstants.CTAP2_ERR_OPERATION_DENIED);
                    return;
                }
                // Enrollment complete!
                bioEnrolled = true;
                bioSendEnrollResponse(apdu, FIDOConstants.BIO_SAMPLE_GOOD);
                break;

            case BIO_PHASE_DELETE:
                // Result of DeleteChar
                bioEnrollPhase = BIO_PHASE_IDLE;
                if (sensorSW == (short) 0x9000) {
                    bioEnrolled = false;
                    bioTemplateFriendlyNameLen = 0;
                }

                // If this deletion was triggered by applet.authenticatorReset(),
                // re-dispatch the reset command now that sensor cleanup is done.
                if (resetPendingAfterBioDelete) {
                    // bioEnrolled is now false (or sensor failed, proceed anyway)
                    // Re-enter authenticatorReset which will skip the sensor
                    // deletion branch and proceed with the main reset transaction.
                    applet.authenticatorReset(apdu);
                    return;
                }

                // Normal (non-reset) deletion: return success
                applet.bufferMem[0] = FIDOConstants.CTAP2_OK;
                applet.doSendResponse(apdu, (short) 1);
                break;

            // ─── UV Verification Phases (biometric user verification) ───

            case BIO_PHASE_UV_GET_KEY:
                // K_bio from the MCU, first UV only. Taken once: a paired applet never replaces its key
                // here (authenticatorReset clears it).
                bioEnrollPhase = BIO_PHASE_IDLE;
                if (sensorSW != (short) 0x9000 || dataLen != BIO_KEY_LEN || bioPaired) {
                    if (bioPresenceOnly && !bioEnrolled && !bioPaired) {
                        // Added by MP: nothing enrolled and the MCU cannot pair (older firmware, no K_bio):
                        // keep the behaviour from before the presence check (UP without a touch) rather
                        // than make every registration/sign-in fail on such a device.
                        bioPresenceOnly = false;
                        bioUpVerified = true;
                        redispatchPending(apdu);
                        return;
                    }
                    bioUvPendingCmd = 0;
                    bioPresenceOnly = false;
                    applet.sendErrorByte(apdu, FIDOConstants.CTAP2_ERR_OPERATION_DENIED);
                    return;
                }
                JCSystem.beginTransaction();
                Util.arrayCopy(apduBytes, apdu.getOffsetCdata(), bioKey, (short) 0, BIO_KEY_LEN);
                bioPaired = true;
                JCSystem.commitTransaction();
                Util.arrayFillNonAtomic(apduBytes, apdu.getOffsetCdata(), BIO_KEY_LEN, (byte) 0);
                sendVerifyRange(apdu);
                break;

            case BIO_PHASE_UV_VERIFY: {
                // MACed VERIFY_RANGE result: trusted only if the HMAC under K_bio checks
                bioEnrollPhase = BIO_PHASE_IDLE;
                final boolean presenceOnly = bioPresenceOnly;
                bioPresenceOnly = false;
                final byte uvResult = verifyRangeResult(apdu, sensorSW, dataLen);

                if (uvResult == UV_RESULT_BAD_MAC || uvResult == UV_RESULT_NOT_PAIRED) {
                    // Added by MP: K_bio recovery. The S-USB factory reset erases the MCU's K_bio, so after
                    // one the MCU answers "not paired" (6F08) or MACs with a new key. Forget ours so the next
                    // UV fetches the key again via SC_BIO_GET_PAIRING_KEY (0x11). Trade-off: this is
                    // trust-on-first-use again, exactly like the first pairing - only the MCU can send
                    // 80 F1 to the card (it is soldered behind the MCU and the firmware refuses host-sent
                    // F0/F1/E2), so whoever can make us re-pair already controls the MCU, which could
                    // equally have lied in the first pairing. A MAC failure on a UV-required request
                    // still costs an attempt below, so re-pairing cannot be used to try fingers for free.
                    forgetBioKey();
                }

                if (uvResult == UV_RESULT_NO_SAMPLE) {
                    // Timeout / no finger / cancel: not a failed match, so no retry is spent.
                    bioUvPendingCmd = 0;
                    applet.sendErrorByte(apdu, FIDOConstants.CTAP2_ERR_USER_ACTION_TIMEOUT);
                    return;
                }

                if (uvResult == UV_RESULT_MATCH) {
                    if (presenceOnly && isUvBlocked()) {
                        // Added by MP: a presence-only request may not unblock UV by matching: UV stays
                        // blocked until a correct PIN (CTAP 2.1 §6.5.5.7). The touch still counts as presence.
                        bioUpVerified = true;
                    } else {
                        // Fingerprint matched — UV verified!
                        bioUvVerified = true;
                        resetUvRetries(); // Added by MP: reset UV retry counter on success
                    }
                    redispatchPending(apdu);
                    return;
                }

                if (uvResult == UV_RESULT_NO_MATCH) {
                    // A finger was captured but it is not the enrolled one. Added by MP: count it even for
                    // a presence-only request while a finger is enrolled - such a request still gets UV on
                    // a match, so not counting would allow unlimited matching attempts through it.
                    if (bioEnrolled) {
                        countUvFailure();
                    }
                    if (presenceOnly) {
                        // Added by MP: user presence is proven, verification is not (UP=1, UV=0).
                        bioUpVerified = true;
                        redispatchPending(apdu);
                        return;
                    }
                    sendUvFailure(apdu, false);
                    return;
                }

                if (uvResult == UV_RESULT_NOT_PAIRED && presenceOnly && !bioEnrolled) {
                    // Added by MP: same fallback as an unpairable MCU in BIO_PHASE_UV_GET_KEY
                    bioUpVerified = true;
                    redispatchPending(apdu);
                    return;
                }

                // INVALID / BAD_MAC / NOT_PAIRED: never user presence.
                if (presenceOnly || uvResult == UV_RESULT_NOT_PAIRED) {
                    // "Not paired" says nothing about the finger, so it costs no UV attempt.
                    bioUvPendingCmd = 0;
                    applet.sendErrorByte(apdu, FIDOConstants.CTAP2_ERR_OPERATION_DENIED);
                    return;
                }
                sendUvFailure(apdu, true);
                return;
            }

            default:
                // Unknown phase
                bioEnrollPhase = BIO_PHASE_IDLE;
                applet.sendErrorByte(apdu, FIDOConstants.CTAP1_ERR_OTHER);
                break;
        }
    }

    /**
     * Added by MP: re-dispatches the command that was paused for the fingerprint, after bioUvVerified or
     * bioUpVerified has been set. Shared by the match, presence and no-pairing-fallback paths.
     */
    private void redispatchPending(APDU apdu) {
        byte pendingCmd = bioUvPendingCmd;
        short pendingLc = bioUvPendingLc;
        bioUvPendingCmd = 0;
        bioUvPendingLc = 0;

        // Clear applet.bufferManager and re-initialize APDU buffer for clean re-entry
        applet.bufferManager.clear();
        applet.bufferManager.initializeAPDU(apdu);
        applet.bufferManager.informAPDUBufferAvailability(apdu, (short) 0xFF);

        // Re-dispatch the pending command from saved applet.bufferMem data
        if (pendingCmd == FIDOConstants.CMD_MAKE_CREDENTIAL) {
            applet.makeCredential(apdu, pendingLc, applet.bufferMem);
        } else if (pendingCmd == FIDOConstants.CMD_GET_ASSERTION) {
            applet.getAssertion(apdu, pendingLc, applet.bufferMem, (short) 0);
        } else if (pendingCmd == FIDOConstants.CMD_CLIENT_PIN) {
            // Added by MP: re-dispatch getPinUvAuthTokenUsingUvWithPermissions
            applet.clientPINSubcommand(apdu, applet.bufferMem, pendingLc);
        } else if (pendingCmd == FIDOConstants.CMD_AUTHENTICATOR_SELECTION) {
            // Added by MP: authenticatorSelection waits for a touch too
            applet.authenticatorSelection(apdu);
        } else {
            bioUvVerified = false;
            bioUpVerified = false;
            applet.sendErrorByte(apdu, FIDOConstants.CTAP1_ERR_OTHER);
        }
    }

    /** Added by MP: drops K_bio so the next UV asks the MCU for it again (SC_BIO_GET_PAIRING_KEY). */
    private void forgetBioKey() {
        // Unpair first: a tear between the two steps then leaves "unpaired" (re-pair next time), never
        // "paired with a zeroed key".
        bioPaired = false;
        Util.arrayFillNonAtomic(bioKey, (short) 0, BIO_KEY_LEN, (byte) 0);
    }

    /** Added by MP: one failed built-in UV attempt. @return true if UV is now blocked */
    private boolean countUvFailure() {
        if (bioUvFails < BIO_UV_MAX_RETRIES) {
            bioUvFails++;
        }
        return bioUvFails >= BIO_UV_MAX_RETRIES;
    }

    /**
     * Added by MP: answers a failed UV-required request (the pending command is dropped).
     *
     * @param count true to count the attempt here (false when the caller already counted it)
     */
    private void sendUvFailure(APDU apdu, boolean count) {
        final byte failedCmd = bioUvPendingCmd;
        bioUvPendingCmd = 0;
        // Added by MP: count the failure on EVERY path (token and ad-hoc). Previously only the
        // clientPIN token path was counted, so fingerprint matching via makeCredential/getAssertion
        // could be retried without limit.
        if (count) {
            countUvFailure();
        }
        if (isUvBlocked()) {
            // Retries exhausted, on either path, until a correct PIN resets them
            applet.sendErrorByte(apdu, FIDOConstants.CTAP2_ERR_UV_BLOCKED);
        } else if (failedCmd == FIDOConstants.CMD_CLIENT_PIN) {
            // Standards token flow expects a UV-specific error
            applet.sendErrorByte(apdu, FIDOConstants.CTAP2_ERR_UV_INVALID);
        } else {
            // Ad-hoc UV path: keep the original error code so existing clients behave the same
            applet.sendErrorByte(apdu, FIDOConstants.CTAP2_ERR_OPERATION_DENIED);
        }
    }

    /**
     * Build and send enrollment status response
     */
    private void bioSendEnrollResponse(APDU apdu, byte sampleStatus) {
        byte[] buffer = applet.bufferMem;
        short offset = 0;

        buffer[offset++] = FIDOConstants.CTAP2_OK;

        // Determine map size: templateId + sampleStatus + remaining
        byte mapSize = (byte)(bioEnrollActive ? 3 : 2);
        buffer[offset++] = (byte)(0xA0 | mapSize); // CBOR map

        if (bioEnrollActive) {
            // templateId (byte string)
            buffer[offset++] = FIDOConstants.BIO_RESP_TEMPLATE_ID;
            buffer[offset++] = (byte)(0x40 | 2); // bstr(2)
            buffer[offset++] = bioEnrollTemplateId[0];
            buffer[offset++] = bioEnrollTemplateId[1];
        }

        // lastEnrollSampleStatus
        buffer[offset++] = FIDOConstants.BIO_RESP_LAST_SAMPLE_STATUS;
        buffer[offset++] = sampleStatus; // unsigned int

        // remainingSamples
        buffer[offset++] = FIDOConstants.BIO_RESP_REMAINING_SAMPLES;
        buffer[offset++] = bioEnrollSamplesRemaining;

        applet.doSendResponse(apdu, offset);
    }

    /**
     * captureNextSample: Capture next enrollment sample via MCU sensor.
     */
    private void bioEnrollCaptureNextWithSensor(APDU apdu) {
        if (!bioEnrollActive) {
            applet.sendErrorByte(apdu, FIDOConstants.CTAP2_ERR_NOT_ALLOWED);
            return;
        }

        bioEnrollPhase = BIO_PHASE_CAPTURE;

        // Request GetEnrollImage from MCU
        byte[] apduBuf = apdu.getBuffer();
        apduBuf[0] = FIDOConstants.SC_BIO_GET_ENROLL_IMAGE;
        apduBuf[1] = 0x00;
        apdu.setOutgoing();
        apdu.setOutgoingLength((short) 2);
        apdu.sendBytes((short) 0, (short) 2);
        ISOException.throwIt(FIDOConstants.SW_BIO_SENSOR_CONTROL);
    }

    /**
     * Enumerate enrolled fingerprints from persistent store.
     */
    private void bioEnumerateEnrollments(APDU apdu) {
        byte[] buffer = applet.bufferMem;
        short offset = 0;

        buffer[offset++] = FIDOConstants.CTAP2_OK;
        buffer[offset++] = (byte) 0xA1; // map(1)
        buffer[offset++] = FIDOConstants.BIO_RESP_TEMPLATE_INFOS;

        if (!bioEnrolled) {
            buffer[offset++] = (byte) 0x80; // array(0)
        } else {
            buffer[offset++] = (byte) 0x81; // array(1) — single slot

            // templateInfo map: templateId + optional friendlyName
            boolean hasName = bioTemplateFriendlyNameLen > 0;
            byte mapSize = (byte)(hasName ? 2 : 1);
            buffer[offset++] = (byte)(0xA0 | mapSize);

            // templateId (subCommandParams key 0x01 per CTAP2.1 spec §6.7)
            buffer[offset++] = FIDOConstants.BIO_SUBCMD_PARAM_TEMPLATE_ID;
            buffer[offset++] = (byte)(0x40 | 2); // bstr(2)
            buffer[offset++] = (byte)(bioEnrollPageId >> 8);
            buffer[offset++] = (byte)(bioEnrollPageId & 0xFF);

            // templateFriendlyName (subCommandParams key 0x02, optional)
            if (hasName) {
                buffer[offset++] = FIDOConstants.BIO_SUBCMD_PARAM_FRIENDLY_NAME;
                if (bioTemplateFriendlyNameLen <= 23) {
                    buffer[offset++] = (byte)(0x60 | bioTemplateFriendlyNameLen); // tstr(n)
                } else {
                    buffer[offset++] = 0x78; // tstr, 1-byte length follows
                    buffer[offset++] = (byte) bioTemplateFriendlyNameLen;
                }
                Util.arrayCopy(bioTemplateFriendlyName, (short) 0, buffer, offset, bioTemplateFriendlyNameLen);
                offset += bioTemplateFriendlyNameLen;
            }
        }

        applet.doSendResponse(apdu, offset);
    }

    /**
     * Store friendly name for an enrolled fingerprint template.
     * Parses subCommandParams CBOR map to extract templateId and templateFriendlyName,
     * then persists the name (similar to bio_set_friendly_name in firmware ctap_bio_enrollment.c).
     */
    private void bioSetFriendlyName(APDU apdu, byte[] reqBuffer, short paramsIdx, short paramsLen, short lc) {
        if (paramsIdx < 0 || paramsLen <= 0) {
            applet.sendErrorByte(apdu, FIDOConstants.CTAP2_ERR_MISSING_PARAMETER);
            return;
        }
        if (!bioEnrolled) {
            applet.sendErrorByte(apdu, FIDOConstants.CTAP2_ERR_NO_FINGERPRINTS);
            return;
        }

        // Parse subCommandParams CBOR map
        short readIdx = paramsIdx;
        short endIdx = (short)(paramsIdx + paramsLen);

        byte mapCount = (byte) applet.getMapEntryCount(apdu, reqBuffer[readIdx]);
        readIdx++;

        short nameIdx = -1;
        short nameLen = 0;
        boolean hasTemplateId = false;

        for (short i = 0; i < mapCount && readIdx < endIdx; i++) {
            byte key = reqBuffer[readIdx++];

            switch (key) {
                case FIDOConstants.BIO_SUBCMD_PARAM_TEMPLATE_ID: // 0x01
                    hasTemplateId = true;
                    readIdx = applet.consumeAnyEntity(apdu, reqBuffer, readIdx, lc);
                    break;
                case FIDOConstants.BIO_SUBCMD_PARAM_FRIENDLY_NAME: { // 0x02
                    // Parse CBOR text string (major type 3)
                    short s = applet.ub(reqBuffer[readIdx]);
                    if (s >= 0x0060 && s <= 0x0077) {
                        // Short text string: length 0-23
                        nameLen = (short)(s - 0x0060);
                        readIdx++;
                        nameIdx = readIdx;
                        readIdx += nameLen;
                    } else if (s == 0x0078) {
                        // Text string with 1-byte length
                        readIdx++;
                        nameLen = applet.ub(reqBuffer[readIdx]);
                        readIdx++;
                        nameIdx = readIdx;
                        readIdx += nameLen;
                    } else {
                        // Unsupported encoding or byte string — skip
                        readIdx = applet.consumeAnyEntity(apdu, reqBuffer, readIdx, lc);
                    }
                    break;
                }
                default:
                    readIdx = applet.consumeAnyEntity(apdu, reqBuffer, readIdx, lc);
                    break;
            }
        }

        if (!hasTemplateId) {
            applet.sendErrorByte(apdu, FIDOConstants.CTAP2_ERR_MISSING_PARAMETER);
            return;
        }

        if (nameIdx >= 0 && nameLen > 0 && nameLen <= FIDOConstants.BIO_MAX_FRIENDLY_NAME_LEN) {
            Util.arrayCopy(reqBuffer, nameIdx, bioTemplateFriendlyName, (short) 0, nameLen);
            bioTemplateFriendlyNameLen = nameLen;
        } else if (nameLen == 0) {
            // Empty name clears the friendly name
            bioTemplateFriendlyNameLen = 0;
        } else {
            applet.sendErrorByte(apdu, FIDOConstants.CTAP1_ERR_INVALID_PARAMETER);
            return;
        }

        applet.bufferMem[0] = FIDOConstants.CTAP2_OK;
        applet.doSendResponse(apdu, (short) 1);
    }

    /**
     * Remove enrolled fingerprint by sending delete command to MCU sensor.
     */
    private void bioRemoveEnrollment(APDU apdu, byte[] reqBuffer, short paramsIdx, short paramsLen) {
        if (!bioEnrolled) {
            // Nothing to remove
            applet.bufferMem[0] = FIDOConstants.CTAP2_OK;
            applet.doSendResponse(apdu, (short) 1);
            return;
        }

        // Added by MP: this is a plain removal, never the tail of an authenticatorReset.
        resetPendingAfterBioDelete = false;
        bioEnrollPhase = BIO_PHASE_DELETE;

        byte[] apduBuf = apdu.getBuffer();
        apduBuf[0] = FIDOConstants.SC_BIO_DELETE_TEMPLATE;
        apduBuf[1] = 0x00;
        // Data: [start_page_hi] [start_page_lo] [count_hi] [count_lo]
        apduBuf[2] = (byte)(bioEnrollPageId >> 8);
        apduBuf[3] = (byte)(bioEnrollPageId & 0xFF);
        apduBuf[4] = 0x00;
        apduBuf[5] = 0x01;
        apdu.setOutgoing();
        apdu.setOutgoingLength((short) 6);
        apdu.sendBytes((short) 0, (short) 6);
        ISOException.throwIt(FIDOConstants.SW_BIO_SENSOR_CONTROL);
    }

    /**
     * Map MCU sensor SW to CTAP2 bio enrollment sample status
     */
    private byte mapSensorSWToSampleStatus(short sw) {
        switch (sw) {
            case (short) 0x9000: return FIDOConstants.BIO_SAMPLE_GOOD;
            case (short) 0x6F02: return FIDOConstants.BIO_SAMPLE_NO_USER_ACTIVITY;
            case (short) 0x6F03: return FIDOConstants.BIO_SAMPLE_POOR_QUALITY;
            case (short) 0x6F04: return FIDOConstants.BIO_SAMPLE_EXISTS;
            // Added by MP: 6F05 is "no finger before the timeout", i.e. no user activity (0x0D);
            // NO_USER_PRESENCE_TRANSITION means the finger was not lifted between samples.
            case (short) 0x6F05: return FIDOConstants.BIO_SAMPLE_NO_USER_ACTIVITY;
            case (short) 0x6F07: return FIDOConstants.BIO_SAMPLE_POOR_QUALITY;
            default:             return FIDOConstants.BIO_SAMPLE_POOR_QUALITY;
        }
    }

    // ─────────────────────────────────────────────────────────────
    //  Added by MP: package-private API used by FIDO2Applet
    // ─────────────────────────────────────────────────────────────

    /** @return true if at least one fingerprint template is enrolled */
    boolean isEnrolled() {
        return bioEnrolled;
    }

    /** @return true if a fingerprint verification has completed and not yet been consumed */
    boolean isUvVerified() {
        return bioUvVerified;
    }

    /**
     * Consumes the one-shot "fingerprint verified" flag.
     *
     * @return true if a fingerprint verification was pending; the flag is cleared as a side effect
     */
    boolean consumeUvVerified() {
        if (bioUvVerified) {
            bioUvVerified = false;
            return true;
        }
        return false;
    }

    /**
     * Consumes the one-shot "a finger touched the sensor" flag (user presence without verification).
     *
     * @return true if presence was proven for the re-dispatched command; the flag is cleared
     */
    boolean consumeUpVerified() {
        if (bioUpVerified) {
            bioUpVerified = false;
            return true;
        }
        return false;
    }

    /** @return true if too many fingerprint attempts failed since the last match or correct PIN */
    boolean isUvBlocked() {
        return bioUvFails >= BIO_UV_MAX_RETRIES;
    }

    /** @return remaining built-in UV attempts before UV is blocked (CTAP2.1 getUVRetries) */
    short getUvRetriesRemaining() {
        final short remaining = (short)(BIO_UV_MAX_RETRIES - bioUvFails);
        return remaining < 0 ? 0 : remaining;
    }

    /**
     * Added by MP: uvRetries back to the maximum. Called on a fingerprint match and on a correct PIN
     * (CTAP 2.1 §6.5.5.7: a successful PIN verification also unblocks built-in UV).
     */
    void resetUvRetries() {
        if (bioUvFails != 0) { // spare an EEPROM write on the common path
            bioUvFails = 0;
        }
    }

    /**
     * Starts fingerprint verification on behalf of a command that must be paused and re-dispatched
     * once the finger has been read. Does not return normally: either an error is sent, or
     * SW_BIO_SENSOR_CONTROL is thrown so the MCU performs the capture.
     *
     * @param apdu       Request/response object
     * @param pendingCmd CTAP command byte to re-dispatch after a successful match
     * @param lc         Length of the pending request, so it can be replayed from bufferMem
     */
    void startUvFor(APDU apdu, byte pendingCmd, short lc) {
        if (isUvBlocked()) {
            applet.sendErrorByte(apdu, FIDOConstants.CTAP2_ERR_UV_BLOCKED);
        }
        bioUvVerified = false;
        bioUpVerified = false;
        bioPresenceOnly = false;
        bioUvPendingCmd = pendingCmd;
        bioUvPendingLc = lc;
        startBioUvVerification(apdu);
        // SW_BIO_SENSOR_CONTROL thrown - never reached
    }

    /**
     * Added by MP: like {@link #startUvFor} for a request that needs only user presence. Any captured
     * finger satisfies it (bioUpVerified), a matching one still sets bioUvVerified. Works with nothing
     * enrolled (the page-10 search simply finds nothing) and is not refused when UV is blocked.
     * Does not return normally.
     *
     * @param apdu       Request/response object
     * @param pendingCmd CTAP command byte to re-dispatch once a finger touched the sensor
     * @param lc         Length of the pending request, so it can be replayed from bufferMem
     */
    void startPresenceFor(APDU apdu, byte pendingCmd, short lc) {
        bioUvVerified = false;
        bioUpVerified = false;
        bioPresenceOnly = true;
        bioUvPendingCmd = pendingCmd;
        bioUvPendingLc = lc;
        startBioUvVerification(apdu);
        // SW_BIO_SENSOR_CONTROL thrown - never reached
    }

    /** Entry point for the MCU sensor-result APDU (CLA=0x80 INS=0xF1). */
    void handleSensorResult(APDU apdu) {
        handleBioSensorResult(apdu);
    }

    /** Entry point for the CTAP2.1 authenticatorBioEnrollment (0x09) command. */
    void handleEnrollmentCommand(APDU apdu, byte[] reqBuffer, short lc) {
        bioEnrollmentSubcommand(apdu, reqBuffer, lc);
    }

    /**
     * Clears per-session fingerprint state. Called on applet SELECT and DESELECT.
     *
     * These fields live in EEPROM, so a power loss ("tear") mid-flow would otherwise leave them stale -
     * most importantly bioUvVerified could survive as true and let the next makeCredential/getAssertion
     * skip the fingerprint entirely. A tear is always followed by a power-up + SELECT, so clearing here
     * closes that window. Safe for in-progress work: the 0x91F0 sensor loop never re-SELECTs mid-flow.
     *
     * Added by MP: bioEnrollActive is deliberately NOT cleared. An enrollment spans several CTAP commands
     * (enrollBegin, enrollCaptureNextSample...) and the firmware re-SELECTs FIDO2 after another applet was
     * used in between, which ended the session and made captureNext fail. Keeping it is harmless: every
     * captureNext still needs a pinUvAuthToken with the be permission, and that token is per power cycle.
     */
    void resetTransientState() {
        bioUvVerified = false;
        bioUpVerified = false;      // Added by MP
        bioPresenceOnly = false;    // Added by MP
        bioUvPendingCmd = 0;
        bioUvPendingLc = 0;
        bioEnrollPhase = BIO_PHASE_IDLE;
        // Added by MP: a reset whose sensor delete never came back (unplug, UART busy, host cancel) left
        // this set, and the next removeEnrollment then re-entered authenticatorReset and erased every
        // credential and the PIN.
        resetPendingAfterBioDelete = false;
    }

    /**
     * Called at the start of authenticatorReset. If a fingerprint is enrolled it is physically removed
     * from the sensor first: this throws SW_BIO_SENSOR_CONTROL so the MCU performs the delete and then
     * re-dispatches the reset. Returns normally once there is nothing left to wipe.
     *
     * @param apdu Request/response object
     */
    void prepareForReset(APDU apdu) {
        if (bioEnrolled && !resetPendingAfterBioDelete) {
            resetPendingAfterBioDelete = true;
            bioEnrollPhase = BIO_PHASE_DELETE;

            byte[] apduBuf = apdu.getBuffer();
            apduBuf[0] = FIDOConstants.SC_BIO_DELETE_TEMPLATE;
            apduBuf[1] = 0x00;
            // Data: [start_page_hi] [start_page_lo] [count_hi] [count_lo]
            apduBuf[2] = (byte)(bioEnrollPageId >> 8);
            apduBuf[3] = (byte)(bioEnrollPageId & 0xFF);
            apduBuf[4] = 0x00;
            apduBuf[5] = 0x01; // count = 1
            apdu.setOutgoing();
            apdu.setOutgoingLength((short) 6);
            apdu.sendBytes((short) 0, (short) 6);
            ISOException.throwIt(FIDOConstants.SW_BIO_SENSOR_CONTROL);
        }
        // Clear the flag in case we re-entered after sensor deletion
        resetPendingAfterBioDelete = false;
    }

    /** Clears enrollment bookkeeping as part of a factory reset (inside the applet's transaction). */
    void onFactoryReset() {
        bioEnrolled = false;
        bioEnrollPageId = 10;
        bioTemplateFriendlyNameLen = 0;
        // Forget K_bio too: the next UV takes the MCU's current key again (e.g. after the S-USB itself
        // was factory reset and made a new one).
        Util.arrayFillNonAtomic(bioKey, (short) 0, BIO_KEY_LEN, (byte) 0);
        bioPaired = false;
        bioUvFails = 0; // Added by MP: uvRetries back to the maximum, like the PIN retries
    }
}
