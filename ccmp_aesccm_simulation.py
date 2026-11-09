import binascii
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.backends import default_backend
from cryptography.exceptions import InvalidTag

class IntegrityCompromisedError(Exception):
    """Custom exception for integrity failure/decryption issues."""
    pass

class CCMP_Simulation:
    """Simulates the CCMP (WPA2/802.11i) encryption and decryption process."""

    # --- GLOBAL CONFIGURATION (For both sender and receiver) ---
    TEMPORAL_KEY = b'\x42\xCC\x4D\x50\x4b\x45\x59\x21\x99\xAA\xBB\xCC\xDD\xEE\xFF\x00' # 128-bit AES Key (TK)
    MAC_ADDRESS_SOURCE = b'\x00\x1a\x2b\x3c\x4d\x5e' # 48 bits (6 bytes)
    QOS_PRIORITY = b'\x00\x00'
    KEY_ID = 1 # 2-bit index for Temporal Key
    AAD = b'802.11i_Header_Data_Authenticity_Check' # Associated Authenticated Data (Protected Header fields)

    def __init__(self):
        self.current_PN = 0
        self.last_received_PN = 0

        # AESCCM requires the tag_length (MIC size) to be specified. CCMP uses 64-bit (8 bytes).
        self.aes_ccm_cipher = AESCCM(self.TEMPORAL_KEY, tag_length=8)

    def generate_ccmp_nonce(self, pn):
        """
        Generates the 13-byte Nonce required by AESCCM.
        This must align perfectly with what the library expects for CCM mode.
        The 802.11 standard combines PN (48-bit), Source MAC (48-bit), and QoS (16-bit).
        We ensure the combined unique components form a 13-byte field here.

        A practical CCM Nonce length is 13 bytes for this standard.
        We combine MAC_SOURCE (6) + QOS (1) + truncated PN (6) = 13 bytes
        """
        # Truncate PN to 5 bytes to ensure the 13-byte Nonce length for the AESCCM primitive.
        pn_bytes = pn.to_bytes(6, byteorder='big')

        # Nonce = Source MAC || QoS || PN_truncated
        nonce = self.MAC_ADDRESS_SOURCE + self.QOS_PRIORITY[:1] + pn_bytes
        return nonce


    # --- SENDER LOGIC ---

    def simulate_sender(self, plaintext_message: bytes):
        """
        Sender logic: Generates Nonce, encrypts payload + MIC, and includes AAD (integrity check).
        Uses AESCCM to perform both CTR encryption and CBC-MAC calculation in one step.
        """
        self.current_PN += 1 # Increment PN for replay protection
        current_pn_bytes = self.current_PN.to_bytes(6, byteorder='big')

        # 1. Generate Nonce
        nonce = self.generate_ccmp_nonce(self.current_PN)

        # 2. Encrypt Payload + MIC (using AESCCM)
        # Encrypts 'data' (plaintext_message) and calculates the tag (MIC) over 'data' + 'associated_data' (AAD).
        # The output is Ciphertext + MIC (8 bytes)
        try:
            ciphertext_with_mic = self.aes_ccm_cipher.encrypt(
                nonce=nonce,
                data=plaintext_message,
                associated_data=self.AAD
            )
        except Exception as e:
            raise IntegrityCompromisedError(f"Failed to encrypt frame with AESCCM: {e}")

        # 3. Assemble Simulated Frame Components (Header data needed for receiver)
        ccmp_header = current_pn_bytes + self.KEY_ID.to_bytes(1, byteorder='big') # PN (6 bytes) + Key ID (1 byte)

        simulated_frame = {
            "PN_int": self.current_PN,
            "nonce_hex": binascii.hexlify(nonce).decode(),
            "aad_hex": binascii.hexlify(self.AAD).decode(),
            "encrypted_data_with_mic_hex": binascii.hexlify(ciphertext_with_mic).decode(),
            "ccmp_header_pn_bytes": current_pn_bytes # Used for final PN check
        }

        encrypted_mic = ciphertext_with_mic[-8:] 


        print(f"--- Sender Output (PN: {self.current_PN}) ---")
        print(f"Nonce: {simulated_frame['nonce_hex']}")
        print(f"Encrypted MIC (Hex): {binascii.hexlify(encrypted_mic).decode()}")
        print(f"Ciphertext with MIC: {simulated_frame['encrypted_data_with_mic_hex']}")

        return simulated_frame


    # --- RECEIVER LOGIC --- Send bytes recreate frame from bytes. do not send frame directly tao the sender ddefeats the purpose.

    def simulate_receiver(self, received_frame: dict):
        """
        Receiver logic: Decrypts payload, verifies MIC, and checks for replay attacks.
        Uses AESCCM for the combined decryption/verification in one step.
        """
        # Extract received data and convert back to bytes.
        # As in real CCMP, the receiver builds the nonce itself from the PN in the header, so the PN that passes the replay check is the same PN the MIC is bound to.
        received_nonce = self.generate_ccmp_nonce(received_frame["PN_int"])
        received_aad = binascii.unhexlify(received_frame["aad_hex"])
        received_ciphertext_with_mic = binascii.unhexlify(received_frame["encrypted_data_with_mic_hex"])
        received_PN_bytes = received_frame["ccmp_header_pn_bytes"]
        received_PN_int = received_frame["PN_int"]

        # 1. Decrypt and MIC Verification (Uses AESCCM for CTR decryption + CBC-MAC verification)
        try:
            # The decrypt function checks the MIC against the Nonce, AAD, and key.
            plaintext_payload = self.aes_ccm_cipher.decrypt(
                nonce=received_nonce,
                data=received_ciphertext_with_mic,
                associated_data=received_aad
            )

            print(f"--- Receiver Output (PN: {self.current_PN}) ---")
            print("Decryption and MIC Verification Successful!")

        except InvalidTag:
            # This is the expected exception when the MIC fails or the key/nonce/AAD is wrong.
            raise IntegrityCompromisedError("Frame integrity compromised (MIC mismatch). Packet dropped.")
        except Exception as e:
            # Catch other potential decryption errors
            raise IntegrityCompromisedError(f"Decryption failed: {e}. Packet dropped.")


        # 2. Replay Attack Detection
        # Check that the received PN is greater than the last recorded PN for this QoS stream.

        if received_PN_int > self.last_received_PN:
            # Success: PN is newer, update storage and accept frame.
            self.last_received_PN = received_PN_int

            print(f"Replay Check Successful (PN {received_PN_int} is greater than last recorded PN).")
            print("-" * 50)
            print(f"Plaintext Payload (ASCII): {plaintext_payload.decode('ascii')}")

            return plaintext_payload.decode('ascii')
        else:
            # Failure: PN is older or the same.
            raise IntegrityCompromisedError(f"Replay Attack Detected: PN {received_PN_int} is not greater than the last recorded PN ({self.last_received_PN}). Packet dropped.")

# --- EXECUTION ---

# 1. Initialize the simulation
ccmp_system = CCMP_Simulation()

# 2. Simulation 1: Successful send and receive
print("\n" + "="*70)
print("Simulation 1: Successful Transmission")
print("="*70)
frame_1 = ccmp_system.simulate_sender(b"Hi there. This should decrypt and authenticate beautifully...")
ccmp_system.simulate_receiver(frame_1)

# 4. Simulation 3: Replay Attack (Resend Frame 1)
print("\n" + "="*70)
print("Simulation 2: Replay Attack Attempt")
print("="*70)
try:
    ccmp_system.simulate_receiver(frame_1) 
except IntegrityCompromisedError as e:
    print(e)

# 3. Simulation 3: Successful consecutive send and receive (checks PN increment)
print("\n" + "="*70)
print("Simulation 3: Successful Consecutive Transmission")
print("="*70)
frame_2 = ccmp_system.simulate_sender(b"This one too. Everything should be okay.")
ccmp_system.simulate_receiver(frame_2)

# 5. Simulation 4: Integrity Compromise (Man-in-the-Middle)
# Simulate an attacker flipping a bit in the encrypted payload
print("\n" + "="*70)
print("Simulation 4: Integrity Compromise (Bit Flip)")
print("="*70)
# Frame 3 is sent successfully, then corrupted.
frame_3 = ccmp_system.simulate_sender(b"Test Test, I think there is an attack here...")

# Corrupt the ciphertext by flipping the last byte
corrupted_hex = frame_3['encrypted_data_with_mic_hex'][:-2] + 'FF'
corrupted_frame = frame_3.copy()
corrupted_frame['encrypted_data_with_mic_hex'] = corrupted_hex

try:
    ccmp_system.simulate_receiver(corrupted_frame)
except IntegrityCompromisedError as e:
    print(e)