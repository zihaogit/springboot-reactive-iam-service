package com.example.springbootbasiclogin.dto.mail;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * Asynchronous email notification message decoupled from HTTP auth request threads.
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class EmailNotificationMessage {

    public static final String TYPE_VERIFY_EMAIL = "VERIFY_EMAIL";
    public static final String TYPE_RESET_PASSWORD = "RESET_PASSWORD";

    private String notificationId;
    private String type;
    private String recipientEmail;
    private String subject;
    private String content;
    private String actionLinkOrToken;
}
