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
package org.apache.shiro.authc.credential;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import org.apache.shiro.authc.AuthenticationInfo;
import org.apache.shiro.authc.AuthenticationToken;
import org.apache.shiro.authc.UsernamePasswordToken;
import org.apache.shiro.realm.AuthenticatingRealm;
import org.junit.Test;


/**
 * @since Jun 10, 2008 4:35:27 PM
 */
public class AllowAllCredentialsMatcherTest {

    @Test
    public void testBasic() {
        assertTrue(new AllowAllCredentialsMatcher().doCredentialsMatch(null, null));
    }

    @Test
    public void multiRealm() {
        final List<Boolean> results = new ArrayList<Boolean>();
        AllowAllCredentialsMatcher matcher = new AllowAllCredentialsMatcher() {
            @Override
            public boolean doCredentialsMatch(AuthenticationToken token, AuthenticationInfo info) {
                boolean result = super.doCredentialsMatch(token, info);
                results.add(result);
                return result;
            }
        };
        AuthenticatingRealm realm = new AuthenticatingRealm(matcher) {
            @Override
            protected AuthenticationInfo doGetAuthenticationInfo(AuthenticationToken token) {
                return null;
            }
        };

        realm.getAuthenticationInfo(new UsernamePasswordToken("unknown", "secret"));

        assertEquals("Simulated credentials should not match", Collections.singletonList(false), results);
    }

}
