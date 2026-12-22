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
package org.apache.shiro.web.filter.mgt;

import org.apache.shiro.web.util.WebUtils;
import org.junit.Test;

import javax.servlet.FilterChain;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import static org.easymock.EasyMock.createNiceMock;
import static org.easymock.EasyMock.expect;
import static org.easymock.EasyMock.replay;
import static org.junit.Assert.assertNotNull;

/**
 * Reproduces the filter chain bypass caused by null path normalization and asserts
 * the fix fails closed.
 *
 * <p>Before the fix, {@link WebUtils#getPathWithinApplication(javax.servlet.http.HttpServletRequest)}
 * returned {@code null} when {@code normalize()} failed (e.g. path traversal above root, like
 * {@code servletPath="/"} + {@code pathInfo="../"}). The {@code null} propagated through
 * {@link PathMatchingFilterChainResolver#getChain}, which matched no patterns and returned
 * {@code null}, causing {@code AbstractShiroFilter} to execute the original, unfiltered
 * container chain.</p>
 *
 * <p>After the fix, normalization failure throws {@link IllegalStateException}, so the
 * request fails closed instead of being served without any Shiro filtering.</p>
 */
public class NullNormalizationBypassPocTest {

    @Test(expected = IllegalStateException.class)
    public void getPathWithinApplicationThrowsForTraversalFromRoot() {
        HttpServletRequest request = request("/", "../");

        WebUtils.getPathWithinApplication(request);
    }

    @Test(expected = IllegalStateException.class)
    public void getPathWithinApplicationThrowsForTraversalAboveRoot() {
        HttpServletRequest request = request("/app", "/../../");

        WebUtils.getPathWithinApplication(request);
    }

    @Test(expected = IllegalStateException.class)
    public void resolverFailsClosedOnTraversalRequest() {
        PathMatchingFilterChainResolver resolver = resolverWithCatchAllChain();
        HttpServletRequest request = request("/", "../");
        HttpServletResponse response = createNiceMock(HttpServletResponse.class);
        FilterChain originalChain = createNiceMock(FilterChain.class);

        // Before the fix this returned null (no pattern matched), which made
        // AbstractShiroFilter fall back to the unfiltered original chain.
        resolver.getChain(request, response, originalChain);
    }

    @Test
    public void resolverStillResolvesNormalRequests() {
        PathMatchingFilterChainResolver resolver = resolverWithCatchAllChain();
        HttpServletRequest request = request("/", "resource/menus");
        HttpServletResponse response = createNiceMock(HttpServletResponse.class);
        FilterChain originalChain = createNiceMock(FilterChain.class);

        assertNotNull(resolver.getChain(request, response, originalChain));
    }

    private static PathMatchingFilterChainResolver resolverWithCatchAllChain() {
        PathMatchingFilterChainResolver resolver = new PathMatchingFilterChainResolver();
        resolver.getFilterChainManager().createChain("/**", "anon");
        return resolver;
    }

    private static HttpServletRequest request(String servletPath, String pathInfo) {
        HttpServletRequest request = createNiceMock(HttpServletRequest.class);
        expect(request.getServletPath()).andReturn(servletPath).anyTimes();
        expect(request.getPathInfo()).andReturn(pathInfo).anyTimes();
        replay(request);
        return request;
    }
}
