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
package org.apache.shiro.web.util;

import org.junit.Test;

import javax.servlet.http.HttpServletRequest;

import static org.easymock.EasyMock.*;
import static org.junit.Assert.assertEquals;

public class PathWithinApplicationDecodingTest {

    @Test
    public void containerDecodedServletPathIsNotDecodedAgain() {
        // the container has already decoded the servlet path: "%25" here was "%2525" on the wire
        HttpServletRequest request = createNiceMock(HttpServletRequest.class);
        expect(request.getContextPath()).andReturn("/app").anyTimes();
        expect(request.getServletPath()).andReturn("/report%25summary").anyTimes();
        expect(request.getPathInfo()).andReturn(null).anyTimes();
        replay(request);

        assertEquals("/report%25summary", WebUtils.getPathWithinApplication(request));
    }
}
