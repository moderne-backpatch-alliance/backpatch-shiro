/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */
package org.apache.shiro.realm;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

import java.util.ArrayList;
import java.util.List;
import org.apache.shiro.authc.AuthenticationException;
import org.apache.shiro.authc.AuthenticationInfo;
import org.apache.shiro.authc.AuthenticationToken;
import org.apache.shiro.authc.UsernamePasswordToken;
import org.apache.shiro.authc.credential.DefaultPasswordService;
import org.apache.shiro.authc.credential.PasswordMatcher;
import org.apache.shiro.crypto.hash.DefaultHashService;
import org.apache.shiro.crypto.hash.Hash;
import org.junit.Test;

public class AuthenticatingRealmJavaTest {

    @Test
    public void authenticatingRealmChecksDefaultHashWhenUserDoesNotExist() {
        RecordingPasswordMatcher passwordMatcher = new RecordingPasswordMatcher();
        AuthenticationToken token = new UsernamePasswordToken("username", "password".toCharArray());
        NullAuthenticatingRealm realm = new NullAuthenticatingRealm();
        realm.setCredentialsMatcher(passwordMatcher);

        assertNull(realm.getAuthenticationInfo(token));
        assertNull(realm.getAuthenticationInfo(token));

        assertEquals(2, passwordMatcher.checked.size());
        assertSame(passwordMatcher.checked.get(0), passwordMatcher.checked.get(1));
        Object simulatedCredentials = passwordMatcher.checked.get(0).getCredentials();
        assertTrue(simulatedCredentials instanceof Hash);
        assertEquals(DefaultPasswordService.DEFAULT_HASH_ALGORITHM, ((Hash) simulatedCredentials).getAlgorithmName());
    }

    @Test
    public void authenticatingRealmChecksConfiguredHashWhenUserDoesNotExist() {
        DefaultHashService sha512HashService = new DefaultHashService();
        sha512HashService.setHashAlgorithmName("SHA-512");
        DefaultPasswordService defaultPasswordService = new DefaultPasswordService();
        defaultPasswordService.setHashService(sha512HashService);
        RecordingPasswordMatcher passwordMatcher = new RecordingPasswordMatcher();
        passwordMatcher.setPasswordService(defaultPasswordService);

        AuthenticationToken token = new UsernamePasswordToken("username", "password".toCharArray());
        NullAuthenticatingRealm realm = new NullAuthenticatingRealm();
        realm.setCredentialsMatcher(passwordMatcher);

        assertNull(realm.getAuthenticationInfo(token));

        assertEquals(1, passwordMatcher.checked.size());
        Object simulatedCredentials = passwordMatcher.checked.get(0).getCredentials();
        assertTrue(simulatedCredentials instanceof Hash);
        assertEquals("SHA-512", ((Hash) simulatedCredentials).getAlgorithmName());
    }

    static class RecordingPasswordMatcher extends PasswordMatcher {

        private final List<AuthenticationInfo> checked = new ArrayList<AuthenticationInfo>();

        @Override
        public boolean doCredentialsMatch(AuthenticationToken token, AuthenticationInfo info) {
            checked.add(info);
            return super.doCredentialsMatch(token, info);
        }
    }

    /**
     * Returns {@code null} for {@link AuthenticatingRealm#doGetAuthenticationInfo(AuthenticationToken)},
     * so that simulatedAuthenticationInfo is being created.
     */
    static class NullAuthenticatingRealm extends AuthenticatingRealm {

        @Override
        protected AuthenticationInfo doGetAuthenticationInfo(AuthenticationToken token)
            throws AuthenticationException {
            return null;
        }
    }
}
