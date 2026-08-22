INSERT INTO analysts (username, email, hashed_password, role, is_active)
VALUES ('augur-soar-bridge', 'augur-bridge@threatpulse.internal', 'x', 'system', true)
ON CONFLICT (username) DO NOTHING;
