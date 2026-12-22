/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.catalina.authenticator;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Session;
import org.apache.catalina.session.StandardSession;

/*
 * Exploit test for CVE-2023-41080: the URL FORM authentication redirects to
 * after a successful login must never be protocol relative.
 */
public class TestFormAuthenticatorRedirect {

    private static String savedRequestURL(String requestURI, String queryString) {
        Session session = new StandardSession(null);
        SavedRequest saved = new SavedRequest();
        saved.setRequestURI(requestURI);
        saved.setQueryString(queryString);
        session.setNote(Constants.FORM_REQUEST_NOTE, saved);
        return new FormAuthenticator().savedRequestURL(session);
    }

    @Test
    public void testNormalRequestURI() {
        Assert.assertEquals("/app/page?a=b", savedRequestURL("/app/page", "a=b"));
    }

    @Test
    public void testDoubleSlash() {
        Assert.assertEquals("/evil.com/path", savedRequestURL("//evil.com/path", null));
    }

    @Test
    public void testManySlashes() {
        Assert.assertEquals("/evil.com?x=y", savedRequestURL("////evil.com", "x=y"));
    }
}
