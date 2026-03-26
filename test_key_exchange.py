from key_exchange import DiffieHellmanConfig

def test_dh():
    # 1. Setup Alice and Bob
    alice = DiffieHellmanConfig()
    bob = DiffieHellmanConfig()
    
    # 2. Generate Public Keys
    print("Generating Keys...")
    pub_a = alice.generate_keys()
    pub_b = bob.generate_keys()
    print(f"Alice Public: {str(pub_a)[:10]}...")
    print(f"Bob Public: {str(pub_b)[:10]}...")
    
    # 3. Exchange and Compute Secret
    print("Computing Secrets...")
    secret_a = alice.compute_shared_secret(pub_b)
    secret_b = bob.compute_shared_secret(pub_a)
    
    # 4. Verify Secrets Match
    if secret_a == secret_b:
        print(f"SUCCESS: Shared Secrets Match! ({str(secret_a)[:10]}...)")
    else:
        print("FAILURE: Secrets Do Not Match!")
        return
        
    # 5. Verify Param Derivation
    print("Deriving Chaos Params...")
    ax0, ay0 = alice.derive_chaos_params()
    bx0, by0 = bob.derive_chaos_params()
    
    print(f"Alice x0, y0: {ax0}, {ay0}")
    print(f"Bob x0, y0: {bx0}, {by0}")
    
    if ax0 == bx0 and ay0 == by0:
        print("SUCCESS: Derived Parameters Match!")
    else:
        print("FAILURE: Parameters Mismatch!")

if __name__ == "__main__":
    test_dh()
