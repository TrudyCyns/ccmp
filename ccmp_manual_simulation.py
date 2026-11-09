import binascii
import math
import hmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.exceptions import InvalidTag

class IntegrityCompromisedError(Exception):
    """Custom exception for integrity failure/decryption issues."""
    pass

class CCMP_Manual_Simulation:
    """
    Simulates the CCMP protocol manually using AES-CTR and AES-CBC-MAC primitives, 
    adhering to the CCM mode's specific B0, C0, and padding rules.
    """
    # --- CONFIGURATION (802.11i / WPA2 Parameters) ---
    TEMPORAL_KEY = b'\x42\xCC\x4D\x50\x4b\x45\x59\x21\x99\xAA\xBB\xCC\xDD\xEE\xFF\x00' # 128-bit TK
    MAC_ADDRESS_SOURCE = b'\x00\x1a\x2b\x3c\x4d\x5e' # 48-bit Source MAC
    QOS_PRIORITY = b'\x00\x00' # 16-bit QoS field (only first byte used in Nonce)
    AAD = b'802.11i_Header_Data_Authenticity_Check' # Associated Authenticated Data
    MIC_LENGTH = 8  # 64-bit MIC (8 bytes)
    BLOCK_SIZE = 16 # 128-bit block size

    def __init__(self):
        """Initializes PN counters."""
        self.current_PN = 0
        self.last_received_PN = 0

    # --- 1. KEY DERIVATION / BLOCK CONSTRUCTION METHODS ---

    def generate_ccmp_nonce(self, pn):
        """
        Generates the 13-byte Nonce (104 bits) for B0/C0 blocks.
        Structure: Source MAC (6) + QoS[0] (1) + PN (6) = 13 bytes.
        """
        pn_bytes = pn.to_bytes(6, byteorder='big')
        
        # Nonce construction prioritizes the full 48-bit PN counter.
        nonce = self.MAC_ADDRESS_SOURCE + self.QOS_PRIORITY[:1] + pn_bytes
        return nonce

    def construct_b0_block(self, nonce_13b, payload_len):
        """
        Constructs the B0 block (16 bytes) for AES-CBC-MAC (MIC).
        B0: Flags (1) + Nonce (13) + Payload_Length (2).
        This is the Initialisation Vector (IV) which is the first block in the CBC-MAC used toc alculate the MIC
        """
        # Flags: AAD=1, M=3 (for 64-bit MIC), L=2 (for 16-bit length field)
        flags = (1 << 6) | ((self.MIC_LENGTH - 2) // 2) << 3 | (2 - 1)
        b0 = bytes([flags])
        
        b0 += nonce_13b
        b0 += payload_len.to_bytes(2, byteorder='big')
        
        return b0

    def construct_c0_block(self, nonce_13b):
        """
        Constructs the C0 block (16 bytes) for AES-CTR (Encryption start block).
        C0: Flags (1) + Nonce (13) + Counter=0 (2)
        This is the initial counter value used as a seen to the AES-CTR process used to encrypt the data.
        """
        # Flags: L=2, Counter=0.
        flags = (2 - 1)
        c0 = bytes([flags])
        
        c0 += nonce_13b
        c0 += b'\x00\x00'
        
        return c0

    # --- 2. CRYPTOGRAPHIC PRIMITIVE SIMULATION ---

    def calculate_mic(self, tk, nonce_13b, aad, plaintext):
        """
        Simulates AES-CBC-MAC to calculate the 64-bit MIC.
        Uses zero-padding and requires manual XOR chain (as is required for CCM).
        """
        
        aad_len = len(aad)
        payload_len = len(plaintext)
        b0 = self.construct_b0_block(nonce_13b, payload_len)
        
        # AAD Formatting: Length (2) + AAD + Zero-Padding
        aad_data = aad_len.to_bytes(2, byteorder='big') + aad
        if len(aad_data) % self.BLOCK_SIZE != 0:
            padding_len = self.BLOCK_SIZE - (len(aad_data) % self.BLOCK_SIZE)
            aad_data += b'\x00' * padding_len
            
        # Payload Formatting: Plaintext + Zero-Padding
        payload_data = plaintext
        if len(payload_data) % self.BLOCK_SIZE != 0:
            padding_len = self.BLOCK_SIZE - (len(payload_data) % self.BLOCK_SIZE)
            payload_data += b'\x00' * padding_len
        
        # The full input to the CBC chain is B0 + AAD + Payload
        mic_input = b0 + aad_data + payload_data
        
        # Perform AES-CBC-MAC chain: T_i = AES(T_{i-1} XOR P_i)
        T_i = b'\x00' * self.BLOCK_SIZE # T_0 is all zeros
        cipher = Cipher(algorithms.AES(tk), modes.ECB(), backend=default_backend())
        encryptor = cipher.encryptor()
        
        for i in range(0, len(mic_input), self.BLOCK_SIZE):
            block = mic_input[i:i+self.BLOCK_SIZE]
            
            # XOR current block (P_i) with previous CBC output (T_i)
            P_i_xor_T_i = bytes([a ^ b for a, b in zip(block, T_i)])
            
            # Encrypt block to generate the next T_i
            T_i = encryptor.update(P_i_xor_T_i)
            
        # Final T_n block is the 128-bit MAC; truncate to 64 bits for the MIC.
        mic = T_i[:self.MIC_LENGTH] 
        return mic

    def encrypt_ctr(self, tk, nonce_13b, data_to_process, start_counter=1):
        """
        Simulates AES-CTR mode (for encryption or decryption).
        Generates the key stream by encrypting C0, C1, C2, etc., and XORs with data.
        CCM reserves counter 0 (A0) for encrypting the MIC, so the pauload starts at counter 1 (start_counter=1) and the MIC is processed with start_counter=0
        """
        
        c0 = self.construct_c0_block(nonce_13b)
        
        num_bytes = len(data_to_process)
        num_blocks = math.ceil(num_bytes / self.BLOCK_SIZE)
        
        # 1. Generate Key Stream
        key_stream = b''
        cipher = Cipher(algorithms.AES(tk), modes.ECB(), backend=default_backend())
        encryptor = cipher.encryptor()
        
        for i in range(num_blocks):
            # Increment the counter field (last 2 bytes)
            counter_val = start_counter + i
            # Construct the C_i block (C0_prefix + counter_val)
            c_i = c0[:-2] + counter_val.to_bytes(2, byteorder='big')
            
            key_stream += encryptor.update(c_i)
        
        # Truncate key stream to exact length of data
        key_stream = key_stream[:num_bytes]

        # 2. XOR Data with Key Stream (Encryption or Decryption)
        output = bytes([a ^ b for a, b in zip(data_to_process, key_stream)])
        
        return output

    # --- 3. SENDER AND RECEIVER LOGIC ---

    def simulate_sender(self, plaintext_message: bytes):
        """Performs encryption: MIC (CBC-MAC) -> Encrypt (CTR) Payload+MIC."""
        self.current_PN += 1 #Increment PN
        
        nonce = self.generate_ccmp_nonce(self.current_PN)
        
        # 1. Calculate MIC (MIC is calculated over AAD + Plaintext)
        calculated_mic = self.calculate_mic(self.TEMPORAL_KEY, nonce, self.AAD, plaintext_message)
        
        # 2. Encrypt: payload with counters 1, 2, ...; MIC with counter 0 (as CCM specifies)
        encrypted_payload = self.encrypt_ctr(self.TEMPORAL_KEY, nonce, plaintext_message, start_counter=1)
        encrypted_mic = self.encrypt_ctr(self.TEMPORAL_KEY, nonce, calculated_mic, start_counter=0)
        ciphertext_with_mic = encrypted_payload + encrypted_mic
        
        simulated_frame = {
            "PN_int": self.current_PN,
            "nonce_bytes": nonce,
            "aad": self.AAD,
            "ciphertext_with_mic": ciphertext_with_mic,
        }
        
        print(f"--- Sender Output (PN: {self.current_PN}) ---")
        print(f"Nonce (Hex): {binascii.hexlify(nonce).decode()}")
        print(f"Calculated MIC (Hex): {binascii.hexlify(calculated_mic).decode()}")
        print(f"Cipher text(Hex): {binascii.hexlify(ciphertext_with_mic).decode()}")
        
        return simulated_frame

    def simulate_receiver(self, received_frame: dict):
        """Performs decryption and verification: Decrypt (CTR) -> Verify MIC -> Check PN."""
        received_PN_int = received_frame["PN_int"]
        # As in real CCMP, the receiver builds the nonce itself from the PN in the header, so the PN that passes the replay check is the same PN the MIC is bound to.
        received_nonce = self.generate_ccmp_nonce(received_PN_int)
        received_aad = received_frame["aad"]
        received_ciphertext_with_mic = received_frame["ciphertext_with_mic"]
        
        # 1. Decrypt (AES-CTR): payload with counters 1, 2, ...; MIC with counter 0
        plaintext_payload = self.encrypt_ctr(self.TEMPORAL_KEY, received_nonce, received_ciphertext_with_mic[:-self.MIC_LENGTH], start_counter=1)
        
        # 2. Recover the received MIC
        received_mic = self.encrypt_ctr(self.TEMPORAL_KEY, received_nonce, received_ciphertext_with_mic[-self.MIC_LENGTH:], start_counter=0)
        
        # 3. Calculate/Verify MIC (MIC is calculated over AAD + Decrypted Plaintext)
        computed_mic = self.calculate_mic(self.TEMPORAL_KEY, received_nonce, received_aad, plaintext_payload)
        
        # if computed_mic != received_mic:
        #     raise IntegrityCompromisedError("Frame integrity compromised (MIC mismatch). ")
        # tha above != comparison stops at the first differung byte and leaks timing. Fixed below witha constant-time implementation:

        if not hmac.compare_digest(computed_mic, received_mic):
            raise IntegrityCompromisedError("Frame integrity compromised (MIC mismatch). ")
            
        print(f"--- Receiver Output (PN: {self.current_PN}) ---")
        print("Decryption and MIC Verification Successful!")
        
        # 4. Replay Attack Detection
        if received_PN_int > self.last_received_PN:
            self.last_received_PN = received_PN_int
            print(f"Replay Check Successful (PN {received_PN_int} is newer).")
            print(f"Plaintext Payload: {plaintext_payload.decode('ascii', errors='ignore')}")
            return plaintext_payload
        else:
            raise IntegrityCompromisedError(f"Replay Attack Detected: PN {received_PN_int} is not newer. ")

# --- EXECUTION: Calling the CCMP Manual Simulation Functionality ---

class CCMP_Simulation_Test:
    """
    Class to instantiate the CCMP_Manual_Simulation and run test cases, 
    demonstrating the functionality of the sender and receiver methods.
    """
    def __init__(self):
        # Create an instance of the main simulation class
        self.ccmp_system = CCMP_Manual_Simulation()

    def run_tests(self):
        print("="*70)
        print("CCMP Manual Simulation Test Run")
        print("="*70)
        
        # Test Case 1: Successful Transmission (PN 1)
        print("\n--- Test 1: Successful Transmission (PN 1) ---")
        message_1 = b"Hi there. This should decrypt and authenticate beautifully..."
        frame_1 = self.ccmp_system.simulate_sender(message_1)

        print(frame_1
              )
        
        try:
            self.ccmp_system.simulate_receiver(frame_1)
        except IntegrityCompromisedError as e:
            print(f"Test 1 Failed Unexpectedly: {e}")

        # Test Case 2: Replay Attempt (PN 1 Resent)
        print("\n--- Test 2: Replay Attack Attempt (Resend PN 1) ---")
        try:
            self.ccmp_system.simulate_receiver(frame_1)
        except IntegrityCompromisedError as e:
            print(f"Test 2 Passed: {e}")
        
        # Test Case 3: Successful Consecutive Transmission (PN 2)
        print("\n--- Test 3: Successful Consecutive Transmission (PN 2) ---")
        message_2 = b"This one too. Everything should be okay."
        frame_2 = self.ccmp_system.simulate_sender(message_2)
        
        try:
            self.ccmp_system.simulate_receiver(frame_2)
        except IntegrityCompromisedError as e:
            print(f"Test 3 Failed Unexpectedly: {e}")

        # Test Case 4: Integrity Compromise (Man-in-the-Middle Bit Flip)
        print("\n--- Test 4: Integrity Compromise (Bit Flip) ---")

        # Frame 3 is sent successfully, then corrupted.
        frame_3 = self.ccmp_system.simulate_sender(b"Test Test, I think there is an attack here...")
        
        # Corrupt the ciphertext of frame 3 by flipping the last byte
        corrupted_ciphertext = frame_3['ciphertext_with_mic'][:-1] + b'\xFF'
        corrupted_frame = frame_3.copy()
        corrupted_frame['ciphertext_with_mic'] = corrupted_ciphertext

        try:
            self.ccmp_system.simulate_receiver(corrupted_frame)
        except IntegrityCompromisedError as e:
            print(f"Test 4 Passed: {e}")

# Run the test
if __name__ == "__main__":
    simulation = CCMP_Simulation_Test()
    simulation.run_tests()