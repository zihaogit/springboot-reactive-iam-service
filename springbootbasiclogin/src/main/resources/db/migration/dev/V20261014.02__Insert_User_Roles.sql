-- V20261014.02__Insert_User_Roles.sql
-- Development seed data for Users and Roles (thin DB stub; credentials & full profile live in FusionAuth)

-- Insert seed users
INSERT INTO users (
    username,
    email,
    active,
    verified
) VALUES
    (
        'JohnDoe',
        'john@example.com',
        TRUE,
        TRUE
    ),
    (
        'admin',
        'admin@example.com',
        TRUE,
        TRUE
    );

-- Insert seed roles
INSERT INTO roles (
    user_id,
    role
) VALUES
    (
        (SELECT id FROM users WHERE username = 'JohnDoe'),
        'USER'
    ),
    (
        (SELECT id FROM users WHERE username = 'admin'),
        'ADMIN'
    );
