package com.example.springbootbasiclogin.service.crypto;

import com.example.springbootbasiclogin.config.ApplicationPropertiesConfig;
import com.example.springbootbasiclogin.exception.CustomException;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class PayloadCryptoServiceTest {

    @Test
    void encryptDecryptRoundTripUsesRandomIvAndDetectsTampering() {
        ApplicationPropertiesConfig props = new ApplicationPropertiesConfig();
        props.getAuth().getJwt().setSecret("super-secret-signing-key-with-at-least-32-bytes!");
        props.getAuth().getBulk().setEncryptionKey("bulk-aes-256-gcm-dedicated-key-32-bytes!");

        PayloadCryptoService crypto = new PayloadCryptoService(props);

        String enc1 = crypto.encrypt("MySecretPassword123!");
        String enc2 = crypto.encrypt("MySecretPassword123!");

        assertThat(enc1).startsWith("enc:v1:");
        assertThat(enc1).doesNotContain("MySecretPassword123!");
        assertThat(enc1).isNotEqualTo(enc2); // fresh random 96-bit IV each call

        assertThat(crypto.decrypt(enc1)).isEqualTo("MySecretPassword123!");
        assertThat(crypto.decrypt(enc2)).isEqualTo("MySecretPassword123!");

        // Flip a character in the ciphertext -> GCM auth tag verification MUST fail
        char lastChar = enc1.charAt(enc1.length() - 2);
        char mutated = (lastChar == 'A') ? 'B' : 'A';
        String tampered = enc1.substring(0, enc1.length() - 2) + mutated + enc1.charAt(enc1.length() - 1);

        assertThatThrownBy(() -> crypto.decrypt(tampered))
                .isInstanceOf(CustomException.class);
    }
}
