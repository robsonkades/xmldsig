/*
 * Copyright 2026 Robson Kades
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// Not compiled by javac: injected into the jar by moditect during `package`. Keeping the
// descriptor out of src/main/java lets IDEs and Surefire run the whitebox tests on the
// classpath, avoiding the JPMS test-patching friction entirely.
/**
 * Provides XML signing and integrity verification for Brazilian fiscal documents.
 * The exported package contains the signing credentials, DOM customization hooks,
 * operation limits and verification results.
 */
module io.github.robsonkades.xmldsig {
    requires java.xml;
    requires java.xml.crypto;
    requires org.apache.santuario.xmlsec;
    requires static org.jspecify;

    exports io.github.robsonkades.xmldsig;
}
