/*!
 * Copyright (c) 2020-2026 Digital Bazaar, Inc.
 */
import * as helpers from './helpers.js';
import * as vc from '@digitalbazaar/vc';
import {driver as _didKeyDriver} from '@digitalbazaar/did-method-key';
import {agent} from '@bedrock/https-agent';
import {documentLoader as brDocLoader} from '@bedrock/jsonld-document-loader';
import {CapabilityAgent} from '@digitalbazaar/webkms-client';
import {
  createDiscloseCryptosuite as createBbs2023DiscloseCryptosuite
} from '@digitalbazaar/bbs-2023-cryptosuite';
import {
  createDiscloseCryptosuite as createEcdsaSd2023DiscloseCryptosuite
} from '@digitalbazaar/ecdsa-sd-2023-cryptosuite';
import {createRequire} from 'node:module';
import {DataIntegrityProof} from '@digitalbazaar/data-integrity';
import {Ed25519Signature2020} from '@digitalbazaar/ed25519-signature-2020';
import {httpClient} from '@digitalbazaar/http-client';
import {util} from '@digitalbazaar/vpqr';

import {mockData} from './mock.data.js';

const require = createRequire(import.meta.url);

const {baseUrl} = mockData;
const serviceType = 'vc-verifier';
const didKeyDriver = _didKeyDriver();

// NOTE: using embedded context in mockCredentials:
// https://www.w3.org/2018/credentials/examples/v1
const mockCredentials = require('./mock-credentials.json');
const mockExpiredCredential = require('./mock-expired-credential.json');

const VC_CONTEXT_1 = 'https://www.w3.org/2018/credentials/v1';

describe('verify APIs', () => {
  let capabilityAgent;
  let verifierConfig;
  let verifierId;
  let rootZcap;
  let oauth2VerifierConfig;
  const zcaps = {};
  beforeEach(async () => {
    const secret = '53ad64ce-8e1d-11ec-bb12-10bf48838a41';
    const handle = 'test';
    capabilityAgent = await CapabilityAgent.fromSecret({secret, handle});

    // create keystore for capability agent
    const keystoreAgent = await helpers.createKeystoreAgent(
      {capabilityAgent});

    // create EDV for storage (creating hmac and kak in the process)
    const {
      edvConfig,
      hmac,
      keyAgreementKey
    } = await helpers.createEdv({capabilityAgent, keystoreAgent});

    // get service agent to delegate to
    const serviceAgentUrl =
      `${baseUrl}/service-agents/${encodeURIComponent(serviceType)}`;
    const {data: serviceAgent} = await httpClient.get(serviceAgentUrl, {
      agent
    });

    // delegate edv, hmac, and key agreement key zcaps to service agent
    const {id: edvId} = edvConfig;
    zcaps.edv = await helpers.delegate({
      controller: serviceAgent.id,
      delegator: capabilityAgent,
      invocationTarget: edvId
    });
    const {keystoreId} = keystoreAgent;
    zcaps.hmac = await helpers.delegate({
      capability: `urn:zcap:root:${encodeURIComponent(keystoreId)}`,
      controller: serviceAgent.id,
      invocationTarget: hmac.id,
      delegator: capabilityAgent
    });
    zcaps.keyAgreementKey = await helpers.delegate({
      capability: `urn:zcap:root:${encodeURIComponent(keystoreId)}`,
      controller: serviceAgent.id,
      invocationTarget: keyAgreementKey.kmsId,
      delegator: capabilityAgent
    });

    // create verifier instance
    verifierConfig = await helpers.createConfig({capabilityAgent, zcaps});
    verifierId = verifierConfig.id;
    rootZcap = `urn:zcap:root:${encodeURIComponent(verifierId)}`;

    // create verifier instance w/oauth2-based authz
    oauth2VerifierConfig = await helpers.createConfig(
      {capabilityAgent, zcaps, oauth2: true});
  });
  describe('/challenges', () => {
    it('create a challenge', async () => {
      let err;
      let result;
      try {
        result = await helpers.createChallenge({capabilityAgent, verifierId});
      } catch(e) {
        err = e;
      }
      assertNoError(err);
      should.exist(result.data);
      result.status.should.equal(200);
      result.data.should.have.keys(['challenge']);
      result.data.challenge.should.be.a('string');
    });
    it('create a challenge w/oauth2', async () => {
      let err;
      let result;
      try {
        const configId = oauth2VerifierConfig.id;
        const accessToken = await helpers.getOAuth2AccessToken(
          {configId, action: 'write', target: '/challenges'});
        result = await helpers.createChallenge(
          {verifierId: configId, accessToken});
      } catch(e) {
        err = e;
      }
      assertNoError(err);
      should.exist(result.data);
      result.status.should.equal(200);
      result.data.should.have.keys(['challenge']);
      result.data.challenge.should.be.a('string');
    });
  });
  describe('/credentials/verify', () => {
    for(const mockCredential of mockCredentials) {
      const {method} = helpers.getDidParts({did: mockCredential.issuer});
      let description;
      const {type, cryptosuite} = mockCredential.proof;
      if(cryptosuite) {
        if(
          cryptosuite === 'ecdsa-rdfc-2019' ||
          cryptosuite === 'ecdsa-jcs-2019' ||
          cryptosuite === 'ecdsa-sd-2023'
        ) {
          const keyType = helpers.getEcdsaAlgorithms({
            credential: mockCredential
          })[0];
          description = `${type} - ${cryptosuite}, keytype: ${keyType}`;
        } else {
          description = `${type} - ${cryptosuite}`;
        }
      } else {
        description = `${type}`;
      }
      description += `, DID method ${method}`;
      describe(description, () => {
        it('verifies a valid credential', async () => {
          let verifiableCredential = structuredClone(mockCredential);
          if(cryptosuite === 'ecdsa-sd-2023') {
            const cryptosuite = createEcdsaSd2023DiscloseCryptosuite({
              selectivePointers: [
                '/credentialSubject/id'
              ]
            });
            const suite = new DataIntegrityProof({cryptosuite});
            const derivedVC = await vc.derive({
              verifiableCredential,
              suite,
              documentLoader: brDocLoader
            });
            verifiableCredential = derivedVC;
          } else if(cryptosuite === 'bbs-2023') {
            const cryptosuite = createBbs2023DiscloseCryptosuite({
              selectivePointers: [
                '/credentialSubject/id'
              ]
            });
            const suite = new DataIntegrityProof({cryptosuite});
            const derivedVC = await vc.derive({
              verifiableCredential,
              suite,
              documentLoader: brDocLoader
            });
            verifiableCredential = derivedVC;
          }
          let error;
          let result;
          try {
            const zcapClient = helpers.createZcapClient({capabilityAgent});
            result = await zcapClient.write({
              url: `${verifierId}/credentials/verify`,
              capability: rootZcap,
              json: {
                options: {
                  checks: ['proof']
                },
                verifiableCredential
              }
            });
          } catch(e) {
            error = e;
          }
          assertNoError(error);
          should.exist(result.data.verified);
          result.data.verified.should.be.a('boolean');
          result.data.verified.should.equal(true);
          const {checks} = result.data;
          checks.should.be.an('array');
          checks.should.have.length(1);
          const [check] = checks;
          check.should.be.a('string');
          check.should.equal('proof');
          should.exist(result.data.results);
          result.data.results.should.be.an('array');
          result.data.results.should.have.length(1);
          const [r] = result.data.results;
          r.verified.should.be.a('boolean');
          r.verified.should.equal(true);
        });
      });
    }

    const version1Credential = mockCredentials.find(
      vc => vc['@context'][0] === VC_CONTEXT_1);
    const version2Credential = mockCredentials.find(
      vc => vc['@context'][0] !== VC_CONTEXT_1);
    const versions = [version1Credential, version2Credential];
    for(const mockCredential of versions) {
      const isVersion1 = mockCredential['@context'][0] === VC_CONTEXT_1;
      const version = isVersion1 ? 'v1' : 'v2';
      describe(`checks expiration on ${version} credential`, () => {
        it('includes proof error on an expired credential', async () => {
          let verifiableCredential = structuredClone(mockCredential);
          delete verifiableCredential.proof;
          // for simplicity, sign with existing capability agent
          const signer = capabilityAgent.getSigner();
          signer.algorithm = 'Ed25519';
          verifiableCredential.issuer = capabilityAgent.id;
          const now = new Date();
          const futureDate = new Date();
          futureDate.setFullYear(now.getFullYear() + 10);
          const expires = futureDate.toISOString().slice(0, -5) + 'Z';
          if(isVersion1) {
            verifiableCredential.issuanceDate =
              now.toISOString().slice(0, -5) + 'Z';
            verifiableCredential.expirationDate = expires;
          } else {
            verifiableCredential.validFrom =
              now.toISOString().slice(0, -5) + 'Z';
            verifiableCredential.validUntil = expires;
          }
          // sign VC with proper expiry
          verifiableCredential = await vc.issue({
            credential: verifiableCredential,
            documentLoader: brDocLoader,
            suite: new Ed25519Signature2020({signer})
          });
          // replace expiry afterwards
          const pastDate = new Date();
          pastDate.setFullYear(now.getFullYear() - 10);
          const changedExpires = pastDate.toISOString().slice(0, -5) + 'Z';
          if(verifiableCredential.issuanceDate) {
            verifiableCredential.expirationDate = changedExpires;
          } else {
            verifiableCredential.validUntil = changedExpires;
          }

          let error;
          let result;
          try {
            const zcapClient = helpers.createZcapClient({capabilityAgent});
            result = await zcapClient.write({
              url: `${verifierId}/credentials/verify`,
              capability: rootZcap,
              json: {
                options: {
                  checks: ['proof']
                },
                verifiableCredential
              }
            });
          } catch(e) {
            error = e;
          }
          should.exist(error);
          should.not.exist(result);
          should.exist(error.data);
          error.data.should.be.an('object');
          error.data.verified.should.be.a('boolean');
          error.data.verified.should.equal(false);
          error.data.error.name.should.equal('VerificationError');
          if(isVersion1) {
            error.data.error.message.should.equal('Credential has expired.');
          } else {
            error.data.error.message.should.include('is after "validUntil"');
          }
          error.data.results[0].proofVerified.should.equal(false);
        });
        it('includes proof result on an expired credential', async () => {
          let verifiableCredential = structuredClone(mockCredential);
          delete verifiableCredential.proof;
          // for simplicity, sign with existing capability agent
          const signer = capabilityAgent.getSigner();
          signer.algorithm = 'Ed25519';
          verifiableCredential.issuer = capabilityAgent.id;
          const now = new Date();
          const pastDate = new Date();
          pastDate.setFullYear(now.getFullYear() - 10);
          const expires = pastDate.toISOString().slice(0, -5) + 'Z';
          if(isVersion1) {
            verifiableCredential.issuanceDate = expires;
            verifiableCredential.expirationDate = expires;
          } else {
            verifiableCredential.validFrom = expires;
            verifiableCredential.validUntil = expires;
          }
          verifiableCredential = await vc.issue({
            credential: verifiableCredential,
            documentLoader: brDocLoader,
            suite: new Ed25519Signature2020({signer})
          });

          let error;
          let result;
          try {
            const zcapClient = helpers.createZcapClient({capabilityAgent});
            result = await zcapClient.write({
              url: `${verifierId}/credentials/verify`,
              capability: rootZcap,
              json: {
                options: {
                  checks: ['proof']
                },
                verifiableCredential
              }
            });
          } catch(e) {
            error = e;
          }
          should.exist(error);
          should.not.exist(result);
          should.exist(error.data);
          error.data.should.be.an('object');
          error.data.verified.should.be.a('boolean');
          error.data.verified.should.equal(false);
          error.data.error.name.should.equal('VerificationError');
          if(isVersion1) {
            error.data.error.message.should.equal('Credential has expired.');
          } else {
            error.data.error.message.should.include('is after "validUntil"');
          }
          error.data.results[0].proofVerified.should.equal(true);
        });
      });
    }

    const [mockCredential] = mockCredentials;
    it('verifies a VC-JWT enveloped credential', async () => {
      let verifiableCredential = structuredClone(mockCredential);
      delete verifiableCredential.proof;
      // for simplicity, sign with existing capability agent
      const signer = capabilityAgent.getSigner();
      signer.algorithm = 'Ed25519';
      verifiableCredential.issuer = capabilityAgent.id;
      verifiableCredential = await helpers.envelopeCredential({
        verifiableCredential,
        signer
      });
      let error;
      let result;
      try {
        const zcapClient = helpers.createZcapClient({capabilityAgent});
        result = await zcapClient.write({
          url: `${verifierId}/credentials/verify`,
          capability: rootZcap,
          json: {
            options: {
              checks: ['proof']
            },
            verifiableCredential
          }
        });
      } catch(e) {
        error = e;
      }
      assertNoError(error);
      should.exist(result.data.verified);
      result.data.verified.should.be.a('boolean');
      result.data.verified.should.equal(true);
      const {checks} = result.data;
      checks.should.be.an('array');
      checks.should.have.length(1);
      const [check] = checks;
      check.should.be.a('string');
      check.should.equal('proof');
      should.exist(result.data.results);
      result.data.results.should.be.an('array');
      result.data.results.should.have.length(1);
      const [r] = result.data.results;
      r.verified.should.be.a('boolean');
      r.verified.should.equal(true);
    });
    it('verifies a VC-JWT enveloped credential with DI', async () => {
      let verifiableCredential = structuredClone(mockCredential);
      delete verifiableCredential.proof;
      // for simplicity, sign with existing capability agent
      const signer = capabilityAgent.getSigner();
      signer.algorithm = 'Ed25519';
      verifiableCredential.issuer = capabilityAgent.id;
      verifiableCredential = await helpers.envelopeCredential({
        verifiableCredential,
        signer
      });
      let error;
      let result;
      try {
        const zcapClient = helpers.createZcapClient({capabilityAgent});
        result = await zcapClient.write({
          url: `${verifierId}/credentials/verify`,
          capability: rootZcap,
          json: {
            options: {
              checks: ['proof']
            },
            verifiableCredential
          }
        });
      } catch(e) {
        error = e;
      }
      assertNoError(error);
      should.exist(result.data.verified);
      result.data.verified.should.be.a('boolean');
      result.data.verified.should.equal(true);
      const {checks} = result.data;
      checks.should.be.an('array');
      checks.should.have.length(1);
      const [check] = checks;
      check.should.be.a('string');
      check.should.equal('proof');
      should.exist(result.data.results);
      result.data.results.should.be.an('array');
      result.data.results.should.have.length(1);
      const [r] = result.data.results;
      r.verified.should.be.a('boolean');
      r.verified.should.equal(true);
    });
    it('verifies a QR code VCB', async () => {
      let verifiableCredential = structuredClone(mockCredential);
      delete verifiableCredential.proof;
      // for simplicity, sign with existing capability agent
      const signer = capabilityAgent.getSigner();
      signer.algorithm = 'Ed25519';
      verifiableCredential.issuer = capabilityAgent.id;
      verifiableCredential = await vc.issue({
        credential: verifiableCredential,
        documentLoader: brDocLoader,
        suite: new Ed25519Signature2020({signer})
      });
      // generate vanilla VCB
      const {payload} = await util.toQrCode({
        header: 'VC1-',
        jsonldDocument: verifiableCredential,
        registryEntryId: 1,
        documentLoader: brDocLoader,
        qrMultibaseEncoding: 'R',
        diagnose: null
      });
      const envelopedVerifiableCredential = {
        '@context': 'https://www.w3.org/ns/credentials/v2',
        id: 'data:application/vcb;barcode-format=qr_code;base64,' +
          Buffer.from(payload, 'utf8').toString('base64'),
        type: 'EnvelopedVerifiableCredential'
      };
      let error;
      let result;
      try {
        const zcapClient = helpers.createZcapClient({capabilityAgent});
        result = await zcapClient.write({
          url: `${verifierId}/credentials/verify`,
          capability: rootZcap,
          json: {
            options: {
              checks: ['proof']
            },
            verifiableCredential: envelopedVerifiableCredential
          }
        });
      } catch(e) {
        error = e;
      }
      assertNoError(error);
      should.exist(result.data.verified);
      result.data.verified.should.be.a('boolean');
      result.data.verified.should.equal(true);
      const {checks} = result.data;
      checks.should.be.an('array');
      checks.should.have.length(1);
      const [check] = checks;
      check.should.be.a('string');
      check.should.equal('proof');
      should.exist(result.data.results);
      result.data.results.should.be.an('array');
      result.data.results.should.have.length(1);
      const [r] = result.data.results;
      r.verified.should.be.a('boolean');
      r.verified.should.equal(true);
    });
    it('verifies a legacy-range QR code VCB', async () => {
      let verifiableCredential = structuredClone(mockCredential);
      delete verifiableCredential.proof;
      // for simplicity, sign with existing capability agent
      const signer = capabilityAgent.getSigner();
      signer.algorithm = 'Ed25519';
      verifiableCredential.issuer = capabilityAgent.id;
      verifiableCredential = await vc.issue({
        credential: verifiableCredential,
        documentLoader: brDocLoader,
        suite: new Ed25519Signature2020({signer})
      });
      // generate vanilla VCB
      const {payload} = await util.toQrCode({
        header: 'VC1-',
        jsonldDocument: verifiableCredential,
        format: 'legacy-range',
        registryEntryId: 1,
        documentLoader: brDocLoader,
        qrMultibaseEncoding: 'R',
        diagnose: null
      });
      const envelopedVerifiableCredential = {
        '@context': 'https://www.w3.org/ns/credentials/v2',
        id: 'data:application/vcb;barcode-format=qr_code;base64,' +
          Buffer.from(payload, 'utf8').toString('base64'),
        type: 'EnvelopedVerifiableCredential'
      };
      let error;
      let result;
      try {
        const zcapClient = helpers.createZcapClient({capabilityAgent});
        result = await zcapClient.write({
          url: `${verifierId}/credentials/verify`,
          capability: rootZcap,
          json: {
            options: {
              checks: ['proof']
            },
            verifiableCredential: envelopedVerifiableCredential
          }
        });
      } catch(e) {
        error = e;
      }
      assertNoError(error);
      should.exist(result.data.verified);
      result.data.verified.should.be.a('boolean');
      result.data.verified.should.equal(true);
      const {checks} = result.data;
      checks.should.be.an('array');
      checks.should.have.length(1);
      const [check] = checks;
      check.should.be.a('string');
      check.should.equal('proof');
      should.exist(result.data.results);
      result.data.results.should.be.an('array');
      result.data.results.should.have.length(1);
      const [r] = result.data.results;
      r.verified.should.be.a('boolean');
      r.verified.should.equal(true);
    });
    it('verifies a legacy-singleton QR code VCB', async () => {
      let verifiableCredential = structuredClone(mockCredential);
      delete verifiableCredential.proof;
      // for simplicity, sign with existing capability agent
      const signer = capabilityAgent.getSigner();
      signer.algorithm = 'Ed25519';
      verifiableCredential.issuer = capabilityAgent.id;
      verifiableCredential = await vc.issue({
        credential: verifiableCredential,
        documentLoader: brDocLoader,
        suite: new Ed25519Signature2020({signer})
      });
      // generate vanilla VCB
      const {payload} = await util.toQrCode({
        header: 'VC1-',
        jsonldDocument: verifiableCredential,
        format: 'legacy-singleton',
        documentLoader: brDocLoader,
        qrMultibaseEncoding: 'R',
        diagnose: null
      });
      const envelopedVerifiableCredential = {
        '@context': 'https://www.w3.org/ns/credentials/v2',
        id: 'data:application/vcb;barcode-format=qr_code;base64,' +
          Buffer.from(payload, 'utf8').toString('base64'),
        type: 'EnvelopedVerifiableCredential'
      };
      let error;
      let result;
      try {
        const zcapClient = helpers.createZcapClient({capabilityAgent});
        result = await zcapClient.write({
          url: `${verifierId}/credentials/verify`,
          capability: rootZcap,
          json: {
            options: {
              checks: ['proof']
            },
            verifiableCredential: envelopedVerifiableCredential
          }
        });
      } catch(e) {
        error = e;
      }
      assertNoError(error);
      should.exist(result.data.verified);
      result.data.verified.should.be.a('boolean');
      result.data.verified.should.equal(true);
      const {checks} = result.data;
      checks.should.be.an('array');
      checks.should.have.length(1);
      const [check] = checks;
      check.should.be.a('string');
      check.should.equal('proof');
      should.exist(result.data.results);
      result.data.results.should.be.an('array');
      result.data.results.should.have.length(1);
      const [r] = result.data.results;
      r.verified.should.be.a('boolean');
      r.verified.should.equal(true);
    });
    it.skip('verifies a QR code VCB w/extra information', async () => {
      // add required CBOR-LD registry entry
      const zcapClient = helpers.createZcapClient({capabilityAgent});
      /* eslint-disable */
      const registryEntry = [
        {
          type: "context",
          table:
          {
            "https://www.w3.org/ns/credentials/v2": 32768,
            "https://w3id.org/vc-barcodes/v1": 32769,
            "https://w3id.org/utopia/v2": 32770
          }
        },
        {
          type: "https://w3id.org/security#cryptosuiteString",
          table:
          {
            "ecdsa-rdfc-2019": 1,
            "ecdsa-sd-2023": 2,
            "eddsa-rdfc-2022": 3,
            "ecdsa-xi-2023": 4
          }
        }
      ];
      /* eslint-enable */
      await zcapClient.write({
        url: `${verifierId}/cborld-registry-entries`,
        json: {id: `urn:cborld:registry-entry:100`, registryEntry},
        capability: rootZcap
      });

      const verifiableCredential = {
        '@context': 'https://www.w3.org/ns/credentials/v2',
        id: 'data:application/vcb;barcode-format=qr_code,' +
          Buffer.from(mockData.vcbs.qr_code, 'utf8').toString('base64'),
        type: 'EnvelopedVerifiableCredential'
      };
      let error;
      let result;
      try {
        result = await zcapClient.write({
          url: `${verifierId}/credentials/verify`,
          capability: rootZcap,
          json: {
            options: {
              checks: ['proof']
            },
            verifiableCredential
          }
        });
      } catch(e) {
        error = e;
      }
      assertNoError(error);
      should.exist(result.data.verified);
      result.data.verified.should.be.a('boolean');
      result.data.verified.should.equal(true);
      const {checks} = result.data;
      checks.should.be.an('array');
      checks.should.have.length(1);
      const [check] = checks;
      check.should.be.a('string');
      check.should.equal('proof');
      should.exist(result.data.results);
      result.data.results.should.be.an('array');
      result.data.results.should.have.length(1);
      const [r] = result.data.results;
      r.verified.should.be.a('boolean');
      r.verified.should.equal(true);
    });
    it('verifies a PDF417 VCB', async () => {
      // add required CBOR-LD registry entry
      const zcapClient = helpers.createZcapClient({capabilityAgent});
      /* eslint-disable */
      const registryEntry = [
        {
          type: "context",
          table:
          {
            "https://www.w3.org/ns/credentials/v2": 32768,
            "https://w3id.org/vc-barcodes/v1": 32769,
            "https://w3id.org/utopia/v2": 32770
          }
        },
        {
          type: "https://w3id.org/security#cryptosuiteString",
          table:
          {
            "ecdsa-rdfc-2019": 1,
            "ecdsa-sd-2023": 2,
            "eddsa-rdfc-2022": 3,
            "ecdsa-xi-2023": 4
          }
        }
      ];
      /* eslint-enable */
      await zcapClient.write({
        url: `${verifierId}/cborld-registry-entries`,
        json: {id: `urn:cborld:registry-entry:100`, registryEntry},
        capability: rootZcap
      });

      const verifiableCredential = {
        '@context': 'https://www.w3.org/ns/credentials/v2',
        id: 'data:application/vcb;barcode-format=pdf417;base64,' +
          Buffer.from(mockData.vcbs.pdf417, 'utf8').toString('base64'),
        type: 'EnvelopedVerifiableCredential'
      };
      let error;
      let result;
      try {
        result = await zcapClient.write({
          url: `${verifierId}/credentials/verify`,
          capability: rootZcap,
          json: {
            options: {
              checks: ['proof']
            },
            verifiableCredential
          }
        });
      } catch(e) {
        error = e;
      }
      assertNoError(error);
      should.exist(result.data.verified);
      result.data.verified.should.be.a('boolean');
      result.data.verified.should.equal(true);
      const {checks} = result.data;
      checks.should.be.an('array');
      checks.should.have.length(1);
      const [check] = checks;
      check.should.be.a('string');
      check.should.equal('proof');
      should.exist(result.data.results);
      result.data.results.should.be.an('array');
      result.data.results.should.have.length(1);
      const [r] = result.data.results;
      r.verified.should.be.a('boolean');
      r.verified.should.equal(true);
    });
    it('verifies a valid credential w/oauth2 w/root scope', async () => {
      const verifiableCredential = structuredClone(mockCredential);
      let error;
      let result;
      try {
        const configId = oauth2VerifierConfig.id;
        const url = `${configId}/credentials/verify`;
        const accessToken = await helpers.getOAuth2AccessToken(
          {configId, action: 'write', target: '/'});
        result = await httpClient.post(url, {
          agent,
          headers: {authorization: `Bearer ${accessToken}`},
          json: {
            options: {
              checks: ['proof']
            },
            verifiableCredential
          }
        });
      } catch(e) {
        error = e;
      }
      assertNoError(error);
      should.exist(result.data.verified);
      result.data.verified.should.be.a('boolean');
      result.data.verified.should.equal(true);
      const {checks} = result.data;
      checks.should.be.an('array');
      checks.should.have.length(1);
      const [check] = checks;
      check.should.be.a('string');
      check.should.equal('proof');
      should.exist(result.data.results);
      result.data.results.should.be.an('array');
      result.data.results.should.have.length(1);
      const [r] = result.data.results;
      r.verified.should.be.a('boolean');
      r.verified.should.equal(true);
    });
    it('verifies a valid credential w/oauth2 w/credentials scope',
      async () => {
        const verifiableCredential = structuredClone(mockCredential);
        let error;
        let result;
        try {
          const configId = oauth2VerifierConfig.id;
          const url = `${configId}/credentials/verify`;
          const accessToken = await helpers.getOAuth2AccessToken(
            {configId, action: 'write', target: '/credentials'});
          result = await httpClient.post(url, {
            agent,
            headers: {authorization: `Bearer ${accessToken}`},
            json: {
              options: {
                checks: ['proof']
              },
              verifiableCredential
            }
          });
        } catch(e) {
          error = e;
        }
        assertNoError(error);
        should.exist(result.data.verified);
        result.data.verified.should.be.a('boolean');
        result.data.verified.should.equal(true);
        const {checks} = result.data;
        checks.should.be.an('array');
        checks.should.have.length(1);
        const [check] = checks;
        check.should.be.a('string');
        check.should.equal('proof');
        should.exist(result.data.results);
        result.data.results.should.be.an('array');
        result.data.results.should.have.length(1);
        const [r] = result.data.results;
        r.verified.should.be.a('boolean');
        r.verified.should.equal(true);
      });
    it('verifies a valid credential w/oauth2 w/targeted scope',
      async () => {
        const verifiableCredential = structuredClone(mockCredential);
        let error;
        let result;
        try {
          const configId = oauth2VerifierConfig.id;
          const url = `${configId}/credentials/verify`;
          const accessToken = await helpers.getOAuth2AccessToken(
            {configId, action: 'write', target: '/credentials/verify'});
          result = await httpClient.post(url, {
            agent,
            headers: {authorization: `Bearer ${accessToken}`},
            json: {
              options: {
                checks: ['proof']
              },
              verifiableCredential
            }
          });
        } catch(e) {
          error = e;
        }
        assertNoError(error);
        should.exist(result.data.verified);
        result.data.verified.should.be.a('boolean');
        result.data.verified.should.equal(true);
        const {checks} = result.data;
        checks.should.be.an('array');
        checks.should.have.length(1);
        const [check] = checks;
        check.should.be.a('string');
        check.should.equal('proof');
        should.exist(result.data.results);
        result.data.results.should.be.an('array');
        result.data.results.should.have.length(1);
        const [r] = result.data.results;
        r.verified.should.be.a('boolean');
        r.verified.should.equal(true);
      });
    it('fails to verify a valid credential w/bad oauth2 scope',
      async () => {
        const verifiableCredential = structuredClone(mockCredential);
        let error;
        let result;
        try {
          const configId = oauth2VerifierConfig.id;
          const url = `${configId}/credentials/verify`;
          const accessToken = await helpers.getOAuth2AccessToken(
            // wrong action: `read`
            {configId, action: 'read', target: '/credentials/verify'});
          result = await httpClient.post(url, {
            agent,
            headers: {authorization: `Bearer ${accessToken}`},
            json: {
              options: {
                checks: ['proof']
              },
              verifiableCredential
            }
          });
        } catch(e) {
          error = e;
        }
        should.exist(error);
        should.not.exist(result);
        error.status.should.equal(403);
        error.data.type.should.equal('NotAllowedError');
        should.exist(error.data.cause);
        should.exist(error.data.cause.details);
        should.exist(error.data.cause.details.code);
        error.data.cause.details.code.should.equal(
          'ERR_JWT_CLAIM_VALIDATION_FAILED');
        should.exist(error.data.cause.details.claim);
        error.data.cause.details.claim.should.equal('scope');
      });
    it('does not verify an invalid credential', async () => {
      const badCredential = structuredClone(mockCredential);
      // change the degree name
      badCredential.credentialSubject.degree.name =
        'Bachelor of Science in Nursing';
      let error;
      let result;
      try {
        const zcapClient = helpers.createZcapClient({capabilityAgent});
        result = await zcapClient.write({
          url: `${verifierId}/credentials/verify`,
          capability: rootZcap,
          json: {
            options: {
              checks: ['proof']
            },
            verifiableCredential: badCredential
          }
        });
      } catch(e) {
        error = e;
      }
      should.exist(error);
      should.not.exist(result);
      should.exist(error.data);
      error.data.should.be.an('object');
      error.data.verified.should.be.a('boolean');
      error.data.verified.should.equal(false);
      error.data.error.name.should.equal('VerificationError');
      error.data.error.errors[0].message.should.equal('Invalid signature.');
    });
    it('does not verify an expired credential', async () => {
      const expiredCredential = structuredClone(mockExpiredCredential);
      let error;
      let result;
      try {
        const zcapClient = helpers.createZcapClient({capabilityAgent});
        result = await zcapClient.write({
          url: `${verifierId}/credentials/verify`,
          capability: rootZcap,
          json: {
            options: {
              checks: ['proof']
            },
            verifiableCredential: expiredCredential
          }
        });
      } catch(e) {
        error = e;
      }
      should.exist(error);
      should.not.exist(result);
      should.exist(error.data);
      error.data.should.be.an('object');
      error.data.verified.should.be.a('boolean');
      error.data.verified.should.equal(false);
      error.data.error.name.should.equal('VerificationError');
      error.data.error.message.should.equal('Credential has expired.');
      error.data.results[0].proofVerified.should.equal(false);
    });
  });

  describe('/credentials/verify responseFormat', () => {
    const verifyWith = async ({options, verifiableCredential}) => {
      const zcapClient = helpers.createZcapClient({capabilityAgent});
      return zcapClient.write({
        url: `${verifierId}/credentials/verify`,
        capability: rootZcap,
        json: {options, verifiableCredential}
      });
    };
    const badCredential = () => {
      const credential = structuredClone(mockCredentials[0]);
      // change the degree name so the signature no longer matches
      credential.credentialSubject.degree.name =
        'Bachelor of Science in Nursing';
      return credential;
    };

    it('uses the vcalm-v0 response by default', async () => {
      const {data} = await verifyWith({
        options: {checks: ['proof']},
        verifiableCredential: mockCredentials[0]
      });
      data.verified.should.equal(true);
      data.results.should.be.an('array');
      data.checks.should.be.an('array');
    });

    it('returns the VCALM response for a valid credential', async () => {
      const {data} = await verifyWith({
        options: {checks: ['proof'], responseFormat: 'vcalm-v1'},
        verifiableCredential: mockCredentials[0]
      });
      data.verified.should.equal(true);
      data.credential.should.be.an('object');
      data.results.should.be.an('object');
      data.results.should.not.be.an('array');
      data.results.proof.should.be.an('array');
      data.results.proof.length.should.be.above(0);
      data.results.proof[0].verified.should.equal(true);
      data.should.not.have.property('checks');
      data.should.not.have.property('problemDetails');
    });

    it('returns VCALM problemDetails for an invalid credential', async () => {
      let error;
      try {
        await verifyWith({
          options: {checks: ['proof'], responseFormat: 'vcalm-v1'},
          verifiableCredential: badCredential()
        });
      } catch(e) {
        error = e;
      }
      should.exist(error);
      error.data.verified.should.equal(false);
      error.data.should.not.have.property('checks');
      error.data.problemDetails.should.be.an('array');
      error.data.problemDetails.length.should.equal(1);
      const [problem] = error.data.problemDetails;
      problem.type.should.equal(
        'https://w3id.org/security#PROOF_VERIFICATION_ERROR');
      problem.title.should.equal('Proof verification failed');
      problem.detail.should.equal('Invalid signature.');
    });

    it('returns the credential when returnCredential is true', async () => {
      const {data} = await verifyWith({
        options: {
          checks: ['proof'],
          responseFormat: 'vcalm-v1',
          returnCredential: true
        },
        verifiableCredential: mockCredentials[0]
      });
      data.verified.should.equal(true);
      // the credential as sent in the request
      data.credential.should.eql(mockCredentials[0]);
    });

    it('returns the decoded VC-JWT credential when returnCredential ' +
      'is true', async () => {
      let verifiableCredential = structuredClone(mockCredentials[0]);
      delete verifiableCredential.proof;
      const signer = capabilityAgent.getSigner();
      signer.algorithm = 'Ed25519';
      verifiableCredential.issuer = capabilityAgent.id;
      verifiableCredential = await helpers.envelopeCredential({
        verifiableCredential, signer
      });
      const {data} = await verifyWith({
        options: {
          checks: ['proof'],
          responseFormat: 'vcalm-v1',
          returnCredential: true
        },
        verifiableCredential
      });
      data.verified.should.equal(true);
      // the decoded credential, not the request envelope
      data.credential.type.should.not.equal('EnvelopedVerifiableCredential');
      data.credential.issuer.should.equal(capabilityAgent.id);
      data.credential.credentialSubject.should.be.an('object');
    });

    it('returns the decoded VCB credential when returnCredential is true',
      async () => {
        let verifiableCredential = structuredClone(mockCredentials[0]);
        delete verifiableCredential.proof;
        const signer = capabilityAgent.getSigner();
        signer.algorithm = 'Ed25519';
        verifiableCredential.issuer = capabilityAgent.id;
        verifiableCredential = await vc.issue({
          credential: verifiableCredential,
          documentLoader: brDocLoader,
          suite: new Ed25519Signature2020({signer})
        });
        const {payload} = await util.toQrCode({
          header: 'VC1-',
          jsonldDocument: verifiableCredential,
          registryEntryId: 1,
          documentLoader: brDocLoader,
          qrMultibaseEncoding: 'R',
          diagnose: null
        });
        const {data} = await verifyWith({
          options: {
            checks: ['proof'],
            responseFormat: 'vcalm-v1',
            returnCredential: true
          },
          verifiableCredential: {
            '@context': 'https://www.w3.org/ns/credentials/v2',
            id: 'data:application/vcb;barcode-format=qr_code;base64,' +
              Buffer.from(payload, 'utf8').toString('base64'),
            type: 'EnvelopedVerifiableCredential'
          }
        });
        data.verified.should.equal(true);
        // the decoded credential that was verified, not the barcode envelope
        data.credential.should.eql(verifiableCredential);
      });

    it('returns the JWT envelope only when returnCredential is true and the ' +
      'JWT does not verify', async () => {
      let verifiableCredential = structuredClone(mockCredentials[0]);
      delete verifiableCredential.proof;
      const signer = capabilityAgent.getSigner();
      signer.algorithm = 'Ed25519';
      verifiableCredential.issuer = capabilityAgent.id;
      verifiableCredential = await helpers.envelopeCredential({
        verifiableCredential, signer
      });
      // corrupt the JWT signature; change a character before the last one,
      // as the last base64url character may only carry padding bits
      const {id} = verifiableCredential;
      const i = id.length - 10;
      const c = id[i] === 'A' ? 'B' : 'A';
      verifiableCredential.id = id.slice(0, i) + c + id.slice(i + 1);
      for(const returnCredential of [true, false, undefined]) {
        let error;
        try {
          await verifyWith({
            options: {
              checks: ['proof'],
              responseFormat: 'vcalm-v1',
              returnCredential
            },
            verifiableCredential
          });
        } catch(e) {
          error = e;
        }
        should.exist(error);
        error.data.verified.should.equal(false);
        if(returnCredential) {
          error.data.credential.should.eql(verifiableCredential);
        } else {
          error.data.should.not.have.property('credential');
        }
      }
    });

    it('returns no credential when returnCredential is true and the ' +
      'request is invalid', async () => {
      let error;
      try {
        await verifyWith({
          options: {
            // not an array
            checks: 'proof',
            responseFormat: 'vcalm-v1',
            returnCredential: true
          },
          verifiableCredential: mockCredentials[0]
        });
      } catch(e) {
        error = e;
      }
      should.exist(error);
      error.data.verified.should.equal(false);
      error.data.should.not.have.property('credential');
      error.data.problemDetails.should.be.an('array');
    });

    it('returns the credential with problemDetails when returnCredential ' +
      'is true and verification fails', async () => {
      const credential = badCredential();
      let error;
      try {
        await verifyWith({
          options: {
            checks: ['proof'],
            responseFormat: 'vcalm-v1',
            returnCredential: true
          },
          verifiableCredential: credential
        });
      } catch(e) {
        error = e;
      }
      should.exist(error);
      error.data.verified.should.equal(false);
      error.data.credential.should.eql(credential);
      error.data.problemDetails.should.be.an('array');
    });

    it('omits the credential when returnCredential is false', async () => {
      const {data} = await verifyWith({
        options: {
          checks: ['proof'],
          responseFormat: 'vcalm-v1',
          returnCredential: false
        },
        verifiableCredential: mockCredentials[0]
      });
      data.verified.should.equal(true);
      data.should.not.have.property('credential');
    });

    it('ignores returnCredential in the vcalm-v0 response', async () => {
      const {data: expected} = await verifyWith({
        options: {checks: ['proof']},
        verifiableCredential: mockCredentials[0]
      });
      const {data} = await verifyWith({
        options: {checks: ['proof'], returnCredential: true},
        verifiableCredential: mockCredentials[0]
      });
      data.should.eql(expected);
    });

    it('rejects an unknown responseFormat', async () => {
      let error;
      try {
        await verifyWith({
          options: {checks: ['proof'], responseFormat: 'bogus'},
          verifiableCredential: mockCredentials[0]
        });
      } catch(e) {
        error = e;
      }
      should.exist(error);
      error.status.should.equal(400);
      error.data.verified.should.equal(false);
      error.data.error.message.should.equal(
        '"options.responseFormat" must be "vcalm-v0" or "vcalm-v1".');
    });

    it('rejects the retired "vc-api" format name', async () => {
      let error;
      try {
        await verifyWith({
          options: {checks: ['proof'], responseFormat: 'vc-api'},
          verifiableCredential: mockCredentials[0]
        });
      } catch(e) {
        error = e;
      }
      should.exist(error);
      error.status.should.equal(400);
      error.data.verified.should.equal(false);
      error.data.error.message.should.equal(
        '"options.responseFormat" must be "vcalm-v0" or "vcalm-v1".');
    });
  });

  describe('/presentations/verify responseFormat', () => {
    // signs a presentation of mockCredentials[0] with a fresh challenge
    const signedPresentation = async ({tamper = false} = {}) => {
      const {data: {challenge}} = await helpers.createChallenge(
        {capabilityAgent, verifierId});
      const {methodFor} = await didKeyDriver.generate();
      const signingKey = methodFor({purpose: 'assertionMethod'});
      const suite = new Ed25519Signature2020({key: signingKey});
      const verifiableCredential = structuredClone(mockCredentials[0]);
      if(tamper) {
        // change the degree name so the credential signature no longer matches
        verifiableCredential.credentialSubject.degree.name =
          'Bachelor of Science in Nursing';
      }
      const presentation = vc.createPresentation({
        holder: 'did:test:foo',
        id: 'urn:uuid:3e793029-d699-4096-8e74-5ebd956c3137',
        verifiableCredential
      });
      await vc.signPresentation({
        presentation, suite, challenge, documentLoader: brDocLoader
      });
      return {challenge, presentation};
    };
    const verifyPresentationWith = async ({options, presentation}) => {
      const zcapClient = helpers.createZcapClient({capabilityAgent});
      return zcapClient.write({
        url: `${verifierId}/presentations/verify`,
        capability: rootZcap,
        json: {options, verifiablePresentation: presentation}
      });
    };

    it('returns the VCALM response for a valid presentation', async () => {
      const {challenge, presentation} = await signedPresentation();
      const {data} = await verifyPresentationWith({
        options: {challenge, checks: ['proof'], responseFormat: 'vcalm-v1'},
        presentation
      });
      data.verified.should.equal(true);
      data.results.presentation.proof.should.be.an('array');
      data.results.presentation.proof[0].verified.should.equal(true);
      data.results.credentials.length.should.equal(1);
      data.results.credentials[0].verified.should.equal(true);
      // the presentation is returned only when returnPresentation is set
      data.should.not.have.property('verifiablePresentation');
      data.should.not.have.property('checks');
      data.should.not.have.property('problemDetails');
    });

    it('returns the presentation when returnPresentation is true', async () => {
      const {challenge, presentation} = await signedPresentation();
      const {data} = await verifyPresentationWith({
        options: {
          challenge,
          checks: ['proof'],
          responseFormat: 'vcalm-v1',
          returnPresentation: true
        },
        presentation
      });
      data.verified.should.equal(true);
      data.verifiablePresentation.should.be.an('object');
      data.verifiablePresentation.proof.should.be.an('object');
    });

    it('returns the decoded VC-JWT presentation when returnPresentation ' +
      'is true', async () => {
      let verifiableCredential = structuredClone(mockCredentials[0]);
      delete verifiableCredential.proof;
      const signer = capabilityAgent.getSigner();
      signer.algorithm = 'Ed25519';
      verifiableCredential.issuer = capabilityAgent.id;
      verifiableCredential = await helpers.envelopeCredential({
        verifiableCredential, signer
      });
      const presentation = vc.createPresentation({
        holder: capabilityAgent.id,
        id: 'urn:uuid:3e793029-d699-4096-8e74-5ebd956c3138'
      });
      presentation['@context'] = [VC_CONTEXT_1];
      presentation.verifiableCredential = [
        verifiableCredential.id.slice('data:application/jwt,'.length)
      ];
      const {data: {challenge}} = await helpers.createChallenge(
        {capabilityAgent, verifierId});
      const domain = 'rp.example';
      const envelopedPresentation = await helpers.envelopePresentation({
        verifiablePresentation: presentation, challenge, domain, signer
      });
      const zcapClient = helpers.createZcapClient({capabilityAgent});
      const {data} = await zcapClient.write({
        url: `${verifierId}/presentations/verify`,
        capability: rootZcap,
        json: {
          options: {
            challenge, domain, checks: ['proof'],
            responseFormat: 'vcalm-v1', returnPresentation: true
          },
          verifiablePresentation: envelopedPresentation
        }
      });
      data.verified.should.equal(true);
      // the decoded presentation, not the request envelope
      data.verifiablePresentation.type.should.be.an('array');
      data.verifiablePresentation.holder.should.equal(capabilityAgent.id);
      data.verifiablePresentation.verifiableCredential.should.be.an('array');
    });

    it('omits the presentation when returnPresentation is false', async () => {
      const {challenge, presentation} = await signedPresentation();
      const {data} = await verifyPresentationWith({
        options: {
          challenge,
          checks: ['proof'],
          responseFormat: 'vcalm-v1',
          returnPresentation: false
        },
        presentation
      });
      data.verified.should.equal(true);
      data.should.not.have.property('verifiablePresentation');
    });

    it('returns VCALM problemDetails for a presentation with an invalid ' +
      'credential', async () => {
      const {challenge, presentation} = await signedPresentation({
        tamper: true
      });
      let error;
      try {
        await verifyPresentationWith({
          options: {challenge, checks: ['proof'], responseFormat: 'vcalm-v1'},
          presentation
        });
      } catch(e) {
        error = e;
      }
      should.exist(error);
      error.data.verified.should.equal(false);
      error.data.results.credentials[0].verified.should.equal(false);
      error.data.problemDetails.should.be.an('array');
      error.data.problemDetails.length.should.equal(1);
      error.data.should.not.have.property('checks');
    });

    it('returns a presentation-shaped VCALM error for a request error',
      async () => {
        const {presentation} = await signedPresentation();
        let error;
        try {
          await verifyPresentationWith({
            // no challenge, so the request fails before verification
            options: {checks: ['proof'], responseFormat: 'vcalm-v1'},
            presentation
          });
        } catch(e) {
          error = e;
        }
        should.exist(error);
        error.data.verified.should.equal(false);
        error.data.should.not.have.property('results');
        error.data.should.not.have.property('checks');
        const [problem] = error.data.problemDetails;
        problem.type.should.equal(
          'https://www.w3.org/TR/vc-data-model#MALFORMED_VALUE_ERROR');
        problem.title.should.equal('Malformed value');
      });

    it('tags an invalid challenge as INVALID_CHALLENGE_ERROR', async () => {
      const {presentation} = await signedPresentation();
      let error;
      try {
        await verifyPresentationWith({
          options: {
            challenge: 'zNotARealChallenge',
            checks: ['challenge', 'proof'],
            responseFormat: 'vcalm-v1'
          },
          presentation
        });
      } catch(e) {
        error = e;
      }
      should.exist(error);
      error.data.verified.should.equal(false);
      error.data.should.not.have.property('results');
      const [problem] = error.data.problemDetails;
      problem.type.should.equal(
        'https://w3id.org/security#INVALID_CHALLENGE_ERROR');
      problem.title.should.equal('Invalid challenge');
    });
  });

  describe('/presentations/verify', () => {
    for(const mockCredential of mockCredentials) {
      let description;
      const {type, cryptosuite} = mockCredential.proof;
      if(cryptosuite) {
        if(
          cryptosuite === 'ecdsa-rdfc-2019' ||
          cryptosuite === 'ecdsa-jcs-2019' ||
          cryptosuite === 'ecdsa-sd-2023'
        ) {
          const keyType = helpers.getEcdsaAlgorithms({
            credential: mockCredential
          })[0];
          description = `${type} - ${cryptosuite}, keytype: ${keyType}`;
        } else {
          description = `${type} - ${cryptosuite}`;
        }
      } else {
        description = `${type}`;
      }
      describe(description, () => {
        it('verifies a valid presentation', async () => {
          // get signing key
          const {methodFor} = await didKeyDriver.generate();
          const signingKey = methodFor({purpose: 'assertionMethod'});
          const suite = new Ed25519Signature2020({key: signingKey});

          let verifiableCredential = structuredClone(mockCredential);
          if(cryptosuite === 'ecdsa-sd-2023') {
            const cryptosuite = createEcdsaSd2023DiscloseCryptosuite({
              selectivePointers: [
                '/credentialSubject/id'
              ]
            });
            const suite = new DataIntegrityProof({cryptosuite});
            const derivedVC = await vc.derive({
              verifiableCredential,
              suite,
              documentLoader: brDocLoader
            });
            verifiableCredential = derivedVC;
          } else if(cryptosuite === 'bbs-2023') {
            const cryptosuite = createBbs2023DiscloseCryptosuite({
              selectivePointers: [
                '/credentialSubject/id'
              ]
            });
            const suite = new DataIntegrityProof({cryptosuite});
            const derivedVC = await vc.derive({
              verifiableCredential,
              suite,
              documentLoader: brDocLoader
            });
            verifiableCredential = derivedVC;
          }
          const presentation = vc.createPresentation({
            holder: 'did:test:foo',
            id: 'urn:uuid:3e793029-d699-4096-8e74-5ebd956c3137',
            verifiableCredential
          });

          // get challenge from verifier
          const {data: {challenge}} = await helpers.createChallenge(
            {capabilityAgent, verifierId});

          await vc.signPresentation({
            presentation,
            suite,
            challenge,
            documentLoader: brDocLoader
          });

          let error;
          let result;
          try {
            const zcapClient = helpers.createZcapClient({capabilityAgent});
            result = await zcapClient.write({
              url: `${verifierId}/presentations/verify`,
              capability: rootZcap,
              json: {
                options: {
                  challenge,
                  checks: ['proof']
                },
                verifiablePresentation: presentation
              }
            });
          } catch(e) {
            error = e;
          }
          assertNoError(error);
          should.exist(result.data.checks);
          const {checks} = result.data;
          checks.should.be.an('array');
          checks.should.have.length(1);
          checks[0].should.be.a('string');
          checks[0].should.equal('proof');
          should.exist(result.data.verified);
          result.data.verified.should.be.a('boolean');
          result.data.verified.should.equal(true);
          should.exist(result.data.presentationResult);
          result.data.presentationResult.should.be.an('object');
          should.exist(result.data.presentationResult.verified);
          result.data.presentationResult.verified.should.be.a('boolean');
          result.data.presentationResult.verified.should.equal(true);
          should.exist(result.data.credentialResults);
          const {data: {credentialResults}} = result;
          credentialResults.should.be.an('array');
          credentialResults.should.have.length(1);
          const [credentialResult] = credentialResults;
          should.exist(credentialResult.verified);
          credentialResult.verified.should.be.a('boolean');
          credentialResult.verified.should.equal(true);
        });
      });
    }
    it('fails a presentation when any of its proofs fails', async () => {
      const verifiableCredential = structuredClone(mockCredentials[0]);
      const presentation = vc.createPresentation({
        holder: 'did:test:foo',
        id: 'urn:uuid:3e793029-d699-4096-8e74-5ebd956c3137',
        verifiableCredential
      });

      // first proof is for a different challenge, so it will not verify
      const {methodFor: methodForFirst} = await didKeyDriver.generate();
      await vc.signPresentation({
        presentation,
        suite: new Ed25519Signature2020(
          {key: methodForFirst({purpose: 'authentication'})}),
        challenge: 'a-different-challenge',
        documentLoader: brDocLoader
      });

      // second proof is for the verifier's challenge, so it will verify
      const {data: {challenge}} = await helpers.createChallenge(
        {capabilityAgent, verifierId});
      const {methodFor: methodForSecond} = await didKeyDriver.generate();
      await vc.signPresentation({
        presentation,
        suite: new Ed25519Signature2020(
          {key: methodForSecond({purpose: 'authentication'})}),
        challenge,
        documentLoader: brDocLoader
      });
      presentation.proof.should.have.length(2);

      let error;
      try {
        const zcapClient = helpers.createZcapClient({capabilityAgent});
        await zcapClient.write({
          url: `${verifierId}/presentations/verify`,
          capability: rootZcap,
          json: {
            options: {challenge, checks: ['proof']},
            verifiablePresentation: presentation
          }
        });
      } catch(e) {
        error = e;
      }
      should.exist(error);
      error.status.should.equal(400);
      error.data.verified.should.equal(false);
      error.data.error.name.should.equal('VerificationError');
      error.data.error.errors[0].message.should.equal(
        'Every proof on the presentation must verify.');
      error.data.presentationResult.verified.should.equal(false);
      error.data.presentationResult.results.should.have.length(2);
      error.data.presentationResult.results.map(r => r.verified)
        .should.have.members([true, false]);
    });
    describe('without the "proof" check', () => {
      async function _verify({proofChallenges}) {
        const presentation = vc.createPresentation({
          holder: 'did:test:foo',
          id: 'urn:uuid:3e793029-d699-4096-8e74-5ebd956c3137',
          verifiableCredential: structuredClone(mockCredentials[0])
        });
        const {data: {challenge}} = await helpers.createChallenge(
          {capabilityAgent, verifierId});
        for(const proofChallenge of proofChallenges) {
          const {methodFor} = await didKeyDriver.generate();
          await vc.signPresentation({
            presentation,
            suite: new Ed25519Signature2020(
              {key: methodFor({purpose: 'authentication'})}),
            challenge: proofChallenge ?? challenge,
            documentLoader: brDocLoader
          });
        }
        const zcapClient = helpers.createZcapClient({capabilityAgent});
        return zcapClient.write({
          url: `${verifierId}/presentations/verify`,
          capability: rootZcap,
          json: {
            options: {challenge, checks: []},
            verifiablePresentation: presentation
          }
        });
      }

      it('verifies a presentation whose proof verifies', async () => {
        // `undefined` signs with the verifier's challenge
        const result = await _verify({proofChallenges: [undefined]});
        result.data.verified.should.equal(true);
      });
      it('fails a presentation whose proof fails', async () => {
        let error;
        try {
          await _verify({proofChallenges: ['a-different-challenge']});
        } catch(e) {
          error = e;
        }
        should.exist(error);
        error.status.should.equal(400);
        error.data.verified.should.equal(false);
        error.data.presentationResult.verified.should.equal(false);
      });
      it('fails a presentation when any of its proofs fails', async () => {
        let error;
        try {
          await _verify(
            {proofChallenges: ['a-different-challenge', undefined]});
        } catch(e) {
          error = e;
        }
        should.exist(error);
        error.status.should.equal(400);
        error.data.verified.should.equal(false);
        error.data.error.errors[0].message.should.equal(
          'Every proof on the presentation must verify.');
      });
    });
    const [mockCredential] = mockCredentials;
    it('verifies a VC-JWT enveloped VP', async () => {
      let verifiableCredential = structuredClone(mockCredential);
      delete verifiableCredential.proof;
      // for simplicity, sign with existing capability agent
      const signer = capabilityAgent.getSigner();
      signer.algorithm = 'Ed25519';
      verifiableCredential.issuer = capabilityAgent.id;
      verifiableCredential = await helpers.envelopeCredential({
        verifiableCredential,
        signer
      });

      const presentation = vc.createPresentation({
        holder: capabilityAgent.id,
        id: 'urn:uuid:3e793029-d699-4096-8e74-5ebd956c3137'
      });
      presentation.verifiableCredential = verifiableCredential;

      // get challenge from verifier
      const {data: {challenge}} = await helpers.createChallenge(
        {capabilityAgent, verifierId});

      const domain = 'rp.example';
      const envelopedPresentation = await helpers.envelopePresentation({
        verifiablePresentation: presentation,
        challenge,
        domain,
        signer
      });

      let error;
      let result;
      try {
        const zcapClient = helpers.createZcapClient({capabilityAgent});
        result = await zcapClient.write({
          url: `${verifierId}/presentations/verify`,
          capability: rootZcap,
          json: {
            options: {
              challenge,
              domain,
              checks: ['proof']
            },
            verifiablePresentation: envelopedPresentation
          }
        });
      } catch(e) {
        error = e;
      }
      assertNoError(error);
      should.exist(result.data.checks);
      const {checks} = result.data;
      checks.should.be.an('array');
      checks.should.have.length(1);
      checks[0].should.be.a('string');
      checks[0].should.equal('proof');
      should.exist(result.data.verified);
      result.data.verified.should.be.a('boolean');
      result.data.verified.should.equal(true);
      should.exist(result.data.presentationResult);
      result.data.presentationResult.should.be.an('object');
      should.exist(result.data.presentationResult.verified);
      result.data.presentationResult.verified.should.be.a('boolean');
      result.data.presentationResult.verified.should.equal(true);
      should.exist(result.data.credentialResults);
      const {data: {credentialResults}} = result;
      credentialResults.should.be.an('array');
      credentialResults.should.have.length(1);
      const [credentialResult] = credentialResults;
      should.exist(credentialResult.verified);
      credentialResult.verified.should.be.a('boolean');
      credentialResult.verified.should.equal(true);
    });
    it('verifies a VC-JWT 1.1 enveloped VP', async () => {
      let verifiableCredential = structuredClone(mockCredential);
      delete verifiableCredential.proof;
      // for simplicity, sign with existing capability agent
      const signer = capabilityAgent.getSigner();
      signer.algorithm = 'Ed25519';
      verifiableCredential.issuer = capabilityAgent.id;
      verifiableCredential = await helpers.envelopeCredential({
        verifiableCredential,
        signer
      });

      const presentation = vc.createPresentation({
        holder: capabilityAgent.id,
        id: 'urn:uuid:3e793029-d699-4096-8e74-5ebd956c3137'
      });
      presentation.verifiableCredential = verifiableCredential;
      // force VC-JWT 1.1 mode with `verifiableCredential` as a string
      presentation['@context'] = [VC_CONTEXT_1];
      const credentialJwt = verifiableCredential.id.slice(
        'data:application/jwt,'.length);
      presentation.verifiableCredential = [credentialJwt];

      // get challenge from verifier
      const {data: {challenge}} = await helpers.createChallenge(
        {capabilityAgent, verifierId});

      const domain = 'rp.example';
      const envelopedPresentation = await helpers.envelopePresentation({
        verifiablePresentation: presentation,
        challenge,
        domain,
        signer
      });

      let error;
      let result;
      try {
        const zcapClient = helpers.createZcapClient({capabilityAgent});
        result = await zcapClient.write({
          url: `${verifierId}/presentations/verify`,
          capability: rootZcap,
          json: {
            options: {
              challenge,
              domain,
              checks: ['proof']
            },
            verifiablePresentation: envelopedPresentation
          }
        });
      } catch(e) {
        error = e;
      }
      assertNoError(error);
      should.exist(result.data.checks);
      const {checks} = result.data;
      checks.should.be.an('array');
      checks.should.have.length(1);
      checks[0].should.be.a('string');
      checks[0].should.equal('proof');
      should.exist(result.data.verified);
      result.data.verified.should.be.a('boolean');
      result.data.verified.should.equal(true);
      should.exist(result.data.presentationResult);
      result.data.presentationResult.should.be.an('object');
      should.exist(result.data.presentationResult.verified);
      result.data.presentationResult.verified.should.be.a('boolean');
      result.data.presentationResult.verified.should.equal(true);
      should.exist(result.data.credentialResults);
      const {data: {credentialResults}} = result;
      credentialResults.should.be.an('array');
      credentialResults.should.have.length(1);
      const [credentialResult] = credentialResults;
      should.exist(credentialResult.verified);
      credentialResult.verified.should.be.a('boolean');
      credentialResult.verified.should.equal(true);
    });
    it('verifies a VC-JWT enveloped VP with DI VC', async () => {
      let verifiableCredential = structuredClone(mockCredential);
      delete verifiableCredential.proof;
      // for simplicity, sign with existing capability agent
      const signer = capabilityAgent.getSigner();
      signer.algorithm = 'Ed25519';
      verifiableCredential.issuer = capabilityAgent.id;
      verifiableCredential = await vc.issue({
        credential: verifiableCredential,
        documentLoader: brDocLoader,
        suite: new Ed25519Signature2020({signer})
      });
      verifiableCredential = await helpers.envelopeCredential({
        verifiableCredential,
        signer
      });

      const presentation = vc.createPresentation({
        holder: capabilityAgent.id,
        id: 'urn:uuid:3e793029-d699-4096-8e74-5ebd956c3137'
      });
      presentation.verifiableCredential = verifiableCredential;

      // get challenge from verifier
      const {data: {challenge}} = await helpers.createChallenge(
        {capabilityAgent, verifierId});

      const domain = 'rp.example';
      const envelopedPresentation = await helpers.envelopePresentation({
        verifiablePresentation: presentation,
        challenge,
        domain,
        signer
      });

      let error;
      let result;
      try {
        const zcapClient = helpers.createZcapClient({capabilityAgent});
        result = await zcapClient.write({
          url: `${verifierId}/presentations/verify`,
          capability: rootZcap,
          json: {
            options: {
              challenge,
              domain,
              checks: ['proof']
            },
            verifiablePresentation: envelopedPresentation
          }
        });
      } catch(e) {
        error = e;
      }
      assertNoError(error);
      should.exist(result.data.checks);
      const {checks} = result.data;
      checks.should.be.an('array');
      checks.should.have.length(1);
      checks[0].should.be.a('string');
      checks[0].should.equal('proof');
      should.exist(result.data.verified);
      result.data.verified.should.be.a('boolean');
      result.data.verified.should.equal(true);
      should.exist(result.data.presentationResult);
      result.data.presentationResult.should.be.an('object');
      should.exist(result.data.presentationResult.verified);
      result.data.presentationResult.verified.should.be.a('boolean');
      result.data.presentationResult.verified.should.equal(true);
      should.exist(result.data.credentialResults);
      const {data: {credentialResults}} = result;
      credentialResults.should.be.an('array');
      credentialResults.should.have.length(1);
      const [credentialResult] = credentialResults;
      should.exist(credentialResult.verified);
      credentialResult.verified.should.be.a('boolean');
      credentialResult.verified.should.equal(true);
    });
    it('verifies a DI VP with a VC-JWT enveloped credential', async () => {
      let verifiableCredential = structuredClone(mockCredential);
      delete verifiableCredential.proof;
      // for simplicity, sign with existing capability agent
      const signer = capabilityAgent.getSigner();
      signer.algorithm = 'Ed25519';
      verifiableCredential.issuer = capabilityAgent.id;
      verifiableCredential = await vc.issue({
        credential: verifiableCredential,
        documentLoader: brDocLoader,
        suite: new Ed25519Signature2020({signer})
      });
      verifiableCredential = await helpers.envelopeCredential({
        verifiableCredential,
        signer
      });

      const presentation = vc.createPresentation({
        holder: capabilityAgent.id,
        id: 'urn:uuid:3e793029-d699-4096-8e74-5ebd956c3137'
      });
      presentation.verifiableCredential = verifiableCredential;

      // get challenge from verifier
      const {data: {challenge}} = await helpers.createChallenge(
        {capabilityAgent, verifierId});

      const domain = 'rp.example';
      await vc.signPresentation({
        presentation,
        suite: new Ed25519Signature2020({signer}),
        challenge,
        domain,
        documentLoader: brDocLoader
      });

      let error;
      let result;
      try {
        const zcapClient = helpers.createZcapClient({capabilityAgent});
        result = await zcapClient.write({
          url: `${verifierId}/presentations/verify`,
          capability: rootZcap,
          json: {
            options: {
              challenge,
              domain,
              checks: ['proof']
            },
            verifiablePresentation: presentation
          }
        });
      } catch(e) {
        error = e;
      }
      assertNoError(error);
      should.exist(result.data.checks);
      const {checks} = result.data;
      checks.should.be.an('array');
      checks.should.have.length(1);
      checks[0].should.be.a('string');
      checks[0].should.equal('proof');
      should.exist(result.data.verified);
      result.data.verified.should.be.a('boolean');
      result.data.verified.should.equal(true);
      should.exist(result.data.presentationResult);
      result.data.presentationResult.should.be.an('object');
      should.exist(result.data.presentationResult.verified);
      result.data.presentationResult.verified.should.be.a('boolean');
      result.data.presentationResult.verified.should.equal(true);
      should.exist(result.data.credentialResults);
      const {data: {credentialResults}} = result;
      credentialResults.should.be.an('array');
      credentialResults.should.have.length(1);
      const [credentialResult] = credentialResults;
      should.exist(credentialResult.verified);
      credentialResult.verified.should.be.a('boolean');
      credentialResult.verified.should.equal(true);
    });
    it('verifies an enveloped VP containing a VCB', async () => {
      let verifiableCredential = structuredClone(mockCredential);
      delete verifiableCredential.id;
      delete verifiableCredential.proof;
      // for simplicity, sign with existing capability agent
      const signer = capabilityAgent.getSigner();
      signer.algorithm = 'Ed25519';
      verifiableCredential.issuer = capabilityAgent.id;
      verifiableCredential = await vc.issue({
        credential: verifiableCredential,
        documentLoader: brDocLoader,
        suite: new Ed25519Signature2020({signer})
      });
      const verifiablePresentation = {
        '@context': 'https://www.w3.org/2018/credentials/v1',
        type: 'VerifiablePresentation',
        verifiableCredential: [verifiableCredential]
      };
      // generate vanilla VCB
      const {payload} = await util.toQrCode({
        header: 'VP1-',
        jsonldDocument: verifiablePresentation,
        registryEntryId: 1,
        documentLoader: brDocLoader,
        qrMultibaseEncoding: 'R',
        diagnose: null
      });
      const envelopedVerifiablePresentation = {
        '@context': 'https://www.w3.org/ns/credentials/v2',
        id: 'data:application/vcb;barcode-format=qr_code;base64,' +
          Buffer.from(payload, 'utf8').toString('base64'),
        type: 'EnvelopedVerifiablePresentation'
      };
      // get challenge from verifier
      const {data: {challenge}} = await helpers.createChallenge(
        {capabilityAgent, verifierId});
      let error;
      let result;
      try {
        const zcapClient = helpers.createZcapClient({capabilityAgent});
        result = await zcapClient.write({
          url: `${verifierId}/presentations/verify`,
          capability: rootZcap,
          json: {
            verifiablePresentation: envelopedVerifiablePresentation,
            options: {
              challenge,
              checks: []
            }
          }
        });
      } catch(e) {
        error = e;
      }
      assertNoError(error);
      should.exist(result.data.verified);
      result.data.verified.should.be.a('boolean');
      result.data.verified.should.equal(true);
      should.exist(result.data.presentationResult);
      result.data.presentationResult.should.be.an('object');
      should.exist(result.data.presentationResult.verified);
      result.data.presentationResult.verified.should.be.a('boolean');
      result.data.presentationResult.verified.should.equal(true);
      should.exist(result.data.credentialResults);
      const {data: {credentialResults}} = result;
      credentialResults.should.be.an('array');
      credentialResults.should.have.length(1);
      const [credentialResult] = credentialResults;
      should.exist(credentialResult.verified);
      credentialResult.verified.should.be.a('boolean');
      credentialResult.verified.should.equal(true);
    });
    it('should not verify an enveloped VP containing a VCB ' +
      'with a bad signature', async () => {
      let verifiableCredential = structuredClone(mockCredential);
      delete verifiableCredential.id;
      delete verifiableCredential.proof;
      // for simplicity, sign with existing capability agent
      const signer = capabilityAgent.getSigner();
      signer.algorithm = 'Ed25519';
      verifiableCredential.issuer = capabilityAgent.id;
      verifiableCredential = await vc.issue({
        credential: verifiableCredential,
        documentLoader: brDocLoader,
        suite: new Ed25519Signature2020({signer})
      });
      verifiableCredential = {
        ...structuredClone(verifiableCredential),
        id: 'http://example.gov/credentials/3732/INVALID-SIGNATURE'
      };
      const verifiablePresentation = {
        '@context': 'https://www.w3.org/2018/credentials/v1',
        type: 'VerifiablePresentation',
        verifiableCredential: [verifiableCredential]
      };
      // generate vanilla VCB
      const {payload} = await util.toQrCode({
        header: 'VP1-',
        jsonldDocument: verifiablePresentation,
        registryEntryId: 1,
        documentLoader: brDocLoader,
        qrMultibaseEncoding: 'R',
        diagnose: null
      });
      const envelopedVerifiablePresentation = {
        '@context': 'https://www.w3.org/ns/credentials/v2',
        id: 'data:application/vcb;barcode-format=qr_code;base64,' +
          Buffer.from(payload, 'utf8').toString('base64'),
        type: 'EnvelopedVerifiablePresentation'
      };
      // get challenge from verifier
      const {data: {challenge}} = await helpers.createChallenge(
        {capabilityAgent, verifierId});
      let error;
      let result;
      try {
        const zcapClient = helpers.createZcapClient({capabilityAgent});
        result = await zcapClient.write({
          url: `${verifierId}/presentations/verify`,
          capability: rootZcap,
          json: {
            verifiablePresentation: envelopedVerifiablePresentation,
            options: {
              challenge,
              checks: []
            }
          }
        });
      } catch(e) {
        error = e;
      }
      should.not.exist(result);
      should.exist(error.data);
      error.data.error.message.should.equal('Verification error.');
      should.exist(error.data.verified);
      error.data.verified.should.be.a('boolean');
      error.data.verified.should.equal(false);
      should.exist(error.data.presentationResult);
      error.data.presentationResult.should.be.an('object');
      should.exist(error.data.presentationResult.verified);
      error.data.presentationResult.verified.should.be.a('boolean');
      error.data.presentationResult.verified.should.equal(false);
      should.exist(error.data.presentationResult.credentialResults);
      const {data: {presentationResult: {credentialResults}}} = error;
      credentialResults.should.be.an('array');
      credentialResults.should.have.length(1);
      const [credentialResult] = credentialResults;
      should.exist(credentialResult.verified);
      credentialResult.verified.should.be.a('boolean');
      credentialResult.verified.should.equal(false);
    });
    it('verifies a DI VP with a VCB enveloped VC', async () => {
      let verifiableCredential = structuredClone(mockCredential);
      delete verifiableCredential.proof;
      // for simplicity, sign with existing capability agent
      const signer = capabilityAgent.getSigner();
      signer.algorithm = 'Ed25519';
      verifiableCredential.issuer = capabilityAgent.id;
      verifiableCredential = await vc.issue({
        credential: verifiableCredential,
        documentLoader: brDocLoader,
        suite: new Ed25519Signature2020({signer})
      });
      const {payload} = await util.toQrCode({
        header: 'VC1-',
        jsonldDocument: verifiableCredential,
        registryEntryId: 1,
        documentLoader: brDocLoader,
        qrMultibaseEncoding: 'R',
        diagnose: null
      });
      verifiableCredential = {
        '@context': ['https://www.w3.org/ns/credentials/v2'],
        id: 'data:application/vcb;barcode-format=qr_code;base64,' +
          Buffer.from(payload, 'utf8').toString('base64'),
        type: 'EnvelopedVerifiableCredential'
      };
      const presentation = vc.createPresentation({
        holder: capabilityAgent.id,
        id: 'urn:uuid:3e793029-d699-4096-8e74-5ebd956c3137'
      });
      presentation.verifiableCredential = verifiableCredential;

      // get challenge from verifier
      const {data: {challenge}} = await helpers.createChallenge(
        {capabilityAgent, verifierId});

      const domain = 'rp.example';
      await vc.signPresentation({
        presentation,
        suite: new Ed25519Signature2020({signer}),
        challenge,
        domain,
        documentLoader: brDocLoader
      });

      let error;
      let result;
      try {
        const zcapClient = helpers.createZcapClient({capabilityAgent});
        result = await zcapClient.write({
          url: `${verifierId}/presentations/verify`,
          capability: rootZcap,
          json: {
            options: {
              challenge,
              domain,
              checks: ['proof']
            },
            verifiablePresentation: presentation
          }
        });
      } catch(e) {
        error = e;
      }
      assertNoError(error);
      should.exist(result.data.checks);
      const {checks} = result.data;
      checks.should.be.an('array');
      checks.should.have.length(1);
      checks[0].should.be.a('string');
      checks[0].should.equal('proof');
      should.exist(result.data.verified);
      result.data.verified.should.be.a('boolean');
      result.data.verified.should.equal(true);
      should.exist(result.data.presentationResult);
      result.data.presentationResult.should.be.an('object');
      should.exist(result.data.presentationResult.verified);
      result.data.presentationResult.verified.should.be.a('boolean');
      result.data.presentationResult.verified.should.equal(true);
      should.exist(result.data.credentialResults);
      const {data: {credentialResults}} = result;
      credentialResults.should.be.an('array');
      credentialResults.should.have.length(1);
      const [credentialResult] = credentialResults;
      should.exist(credentialResult.verified);
      credentialResult.verified.should.be.a('boolean');
      credentialResult.verified.should.equal(true);
    });
    it('verifies a DI VP w/legacy-range VCB enveloped VC', async () => {
      let verifiableCredential = structuredClone(mockCredential);
      delete verifiableCredential.proof;
      // for simplicity, sign with existing capability agent
      const signer = capabilityAgent.getSigner();
      signer.algorithm = 'Ed25519';
      verifiableCredential.issuer = capabilityAgent.id;
      verifiableCredential = await vc.issue({
        credential: verifiableCredential,
        documentLoader: brDocLoader,
        suite: new Ed25519Signature2020({signer})
      });
      const {payload} = await util.toQrCode({
        header: 'VC1-',
        jsonldDocument: verifiableCredential,
        format: 'legacy-range',
        registryEntryId: 1,
        documentLoader: brDocLoader,
        qrMultibaseEncoding: 'R',
        diagnose: null
      });
      verifiableCredential = {
        '@context': ['https://www.w3.org/ns/credentials/v2'],
        id: 'data:application/vcb;barcode-format=qr_code;base64,' +
          Buffer.from(payload, 'utf8').toString('base64'),
        type: 'EnvelopedVerifiableCredential'
      };
      const presentation = vc.createPresentation({
        holder: capabilityAgent.id,
        id: 'urn:uuid:3e793029-d699-4096-8e74-5ebd956c3137'
      });
      presentation.verifiableCredential = verifiableCredential;

      // get challenge from verifier
      const {data: {challenge}} = await helpers.createChallenge(
        {capabilityAgent, verifierId});

      const domain = 'rp.example';
      await vc.signPresentation({
        presentation,
        suite: new Ed25519Signature2020({signer}),
        challenge,
        domain,
        documentLoader: brDocLoader
      });

      let error;
      let result;
      try {
        const zcapClient = helpers.createZcapClient({capabilityAgent});
        result = await zcapClient.write({
          url: `${verifierId}/presentations/verify`,
          capability: rootZcap,
          json: {
            options: {
              challenge,
              domain,
              checks: ['proof']
            },
            verifiablePresentation: presentation
          }
        });
      } catch(e) {
        error = e;
      }
      assertNoError(error);
      should.exist(result.data.checks);
      const {checks} = result.data;
      checks.should.be.an('array');
      checks.should.have.length(1);
      checks[0].should.be.a('string');
      checks[0].should.equal('proof');
      should.exist(result.data.verified);
      result.data.verified.should.be.a('boolean');
      result.data.verified.should.equal(true);
      should.exist(result.data.presentationResult);
      result.data.presentationResult.should.be.an('object');
      should.exist(result.data.presentationResult.verified);
      result.data.presentationResult.verified.should.be.a('boolean');
      result.data.presentationResult.verified.should.equal(true);
      should.exist(result.data.credentialResults);
      const {data: {credentialResults}} = result;
      credentialResults.should.be.an('array');
      credentialResults.should.have.length(1);
      const [credentialResult] = credentialResults;
      should.exist(credentialResult.verified);
      credentialResult.verified.should.be.a('boolean');
      credentialResult.verified.should.equal(true);
    });
    it('verifies a DI VP w/legacy-singleton VCB enveloped VC', async () => {
      let verifiableCredential = structuredClone(mockCredential);
      delete verifiableCredential.proof;
      // for simplicity, sign with existing capability agent
      const signer = capabilityAgent.getSigner();
      signer.algorithm = 'Ed25519';
      verifiableCredential.issuer = capabilityAgent.id;
      verifiableCredential = await vc.issue({
        credential: verifiableCredential,
        documentLoader: brDocLoader,
        suite: new Ed25519Signature2020({signer})
      });
      const {payload} = await util.toQrCode({
        header: 'VC1-',
        jsonldDocument: verifiableCredential,
        format: 'legacy-singleton',
        documentLoader: brDocLoader,
        qrMultibaseEncoding: 'R',
        diagnose: null
      });
      verifiableCredential = {
        '@context': ['https://www.w3.org/ns/credentials/v2'],
        id: 'data:application/vcb;barcode-format=qr_code;base64,' +
          Buffer.from(payload, 'utf8').toString('base64'),
        type: 'EnvelopedVerifiableCredential'
      };
      const presentation = vc.createPresentation({
        holder: capabilityAgent.id,
        id: 'urn:uuid:3e793029-d699-4096-8e74-5ebd956c3137'
      });
      presentation.verifiableCredential = verifiableCredential;

      // get challenge from verifier
      const {data: {challenge}} = await helpers.createChallenge(
        {capabilityAgent, verifierId});

      const domain = 'rp.example';
      await vc.signPresentation({
        presentation,
        suite: new Ed25519Signature2020({signer}),
        challenge,
        domain,
        documentLoader: brDocLoader
      });

      let error;
      let result;
      try {
        const zcapClient = helpers.createZcapClient({capabilityAgent});
        result = await zcapClient.write({
          url: `${verifierId}/presentations/verify`,
          capability: rootZcap,
          json: {
            options: {
              challenge,
              domain,
              checks: ['proof']
            },
            verifiablePresentation: presentation
          }
        });
      } catch(e) {
        error = e;
      }
      assertNoError(error);
      should.exist(result.data.checks);
      const {checks} = result.data;
      checks.should.be.an('array');
      checks.should.have.length(1);
      checks[0].should.be.a('string');
      checks[0].should.equal('proof');
      should.exist(result.data.verified);
      result.data.verified.should.be.a('boolean');
      result.data.verified.should.equal(true);
      should.exist(result.data.presentationResult);
      result.data.presentationResult.should.be.an('object');
      should.exist(result.data.presentationResult.verified);
      result.data.presentationResult.verified.should.be.a('boolean');
      result.data.presentationResult.verified.should.equal(true);
      should.exist(result.data.credentialResults);
      const {data: {credentialResults}} = result;
      credentialResults.should.be.an('array');
      credentialResults.should.have.length(1);
      const [credentialResult] = credentialResults;
      should.exist(credentialResult.verified);
      credentialResult.verified.should.be.a('boolean');
      credentialResult.verified.should.equal(true);
    });
    it('verifies a VC-JWT + DI VP', async () => {
      let verifiableCredential = structuredClone(mockCredential);
      delete verifiableCredential.proof;
      // for simplicity, sign with existing capability agent
      const signer = capabilityAgent.getSigner();
      signer.algorithm = 'Ed25519';
      verifiableCredential.issuer = capabilityAgent.id;
      verifiableCredential = await vc.issue({
        credential: verifiableCredential,
        documentLoader: brDocLoader,
        suite: new Ed25519Signature2020({signer})
      });
      verifiableCredential = await helpers.envelopeCredential({
        verifiableCredential,
        signer
      });

      const presentation = vc.createPresentation({
        holder: capabilityAgent.id,
        id: 'urn:uuid:3e793029-d699-4096-8e74-5ebd956c3137'
      });
      presentation.verifiableCredential = verifiableCredential;

      // get challenge from verifier
      const {data: {challenge}} = await helpers.createChallenge(
        {capabilityAgent, verifierId});

      const domain = 'rp.example';
      await vc.signPresentation({
        presentation,
        suite: new Ed25519Signature2020({signer}),
        challenge,
        domain,
        documentLoader: brDocLoader
      });

      const envelopedPresentation = await helpers.envelopePresentation({
        verifiablePresentation: presentation,
        challenge,
        domain,
        signer
      });

      let error;
      let result;
      try {
        const zcapClient = helpers.createZcapClient({capabilityAgent});
        result = await zcapClient.write({
          url: `${verifierId}/presentations/verify`,
          capability: rootZcap,
          json: {
            options: {
              challenge,
              domain,
              checks: ['proof']
            },
            verifiablePresentation: envelopedPresentation
          }
        });
      } catch(e) {
        error = e;
      }
      assertNoError(error);
      should.exist(result.data.checks);
      const {checks} = result.data;
      checks.should.be.an('array');
      checks.should.have.length(1);
      checks[0].should.be.a('string');
      checks[0].should.equal('proof');
      should.exist(result.data.verified);
      result.data.verified.should.be.a('boolean');
      result.data.verified.should.equal(true);
      should.exist(result.data.presentationResult);
      result.data.presentationResult.should.be.an('object');
      should.exist(result.data.presentationResult.verified);
      result.data.presentationResult.verified.should.be.a('boolean');
      result.data.presentationResult.verified.should.equal(true);
      should.exist(result.data.credentialResults);
      const {data: {credentialResults}} = result;
      credentialResults.should.be.an('array');
      credentialResults.should.have.length(1);
      const [credentialResult] = credentialResults;
      should.exist(credentialResult.verified);
      credentialResult.verified.should.be.a('boolean');
      credentialResult.verified.should.equal(true);
    });
    it('fails to verify a VC-JWT enveloped VP with DI VC', async () => {
      let verifiableCredential = structuredClone(mockCredential);
      // intentionally keep proof and change `issuer`...
      // for simplicity, sign with existing capability agent
      const signer = capabilityAgent.getSigner();
      signer.algorithm = 'Ed25519';
      verifiableCredential.issuer = capabilityAgent.id;
      verifiableCredential = await vc.issue({
        credential: verifiableCredential,
        documentLoader: brDocLoader,
        suite: new Ed25519Signature2020({signer})
      });
      verifiableCredential = await helpers.envelopeCredential({
        verifiableCredential,
        signer
      });

      const presentation = vc.createPresentation({
        holder: capabilityAgent.id,
        id: 'urn:uuid:3e793029-d699-4096-8e74-5ebd956c3137'
      });
      presentation.verifiableCredential = verifiableCredential;

      // get challenge from verifier
      const {data: {challenge}} = await helpers.createChallenge(
        {capabilityAgent, verifierId});

      const domain = 'rp.example';
      const envelopedPresentation = await helpers.envelopePresentation({
        verifiablePresentation: presentation,
        challenge,
        domain,
        signer
      });

      let error;
      let result;
      try {
        const zcapClient = helpers.createZcapClient({capabilityAgent});
        result = await zcapClient.write({
          url: `${verifierId}/presentations/verify`,
          capability: rootZcap,
          json: {
            options: {
              challenge,
              domain,
              checks: ['proof']
            },
            verifiablePresentation: envelopedPresentation
          }
        });
      } catch(e) {
        error = e;
      }
      should.exist(error);
      should.not.exist(result);
      should.exist(error.data.checks);
      const {checks} = error.data;
      checks.should.be.an('array');
      checks.should.have.length(1);
      checks[0].should.be.an('object');
      checks[0].check.should.eql(['proof']);
      should.exist(error.data.verified);
      error.data.verified.should.be.a('boolean');
      error.data.verified.should.equal(false);
      should.exist(error.data.error);
      error.data.error.name.should.equal('VerificationError');
      error.data.credentialResults[0].verified.should.equal(false);
      const proofResults = error.data.credentialResults[0].proofResult.results;
      // one proof should pass, one should fail
      const same = (proofResults[0].verified === proofResults[1].verified);
      same.should.equal(false);
      const failedProofResult = !proofResults[0].verified ?
        proofResults[0] : proofResults[1];
      failedProofResult.verified.should.equal(false);
      failedProofResult.error.message.should.equal('Invalid signature.');
    });
    it('fails a VC-JWT + DI VP with an invalid credential', async () => {
      let verifiableCredential = structuredClone(mockCredential);
      delete verifiableCredential.proof;
      // for simplicity, sign with existing capability agent
      const signer = capabilityAgent.getSigner();
      signer.algorithm = 'Ed25519';
      verifiableCredential.issuer = capabilityAgent.id;
      verifiableCredential = await vc.issue({
        credential: verifiableCredential,
        documentLoader: brDocLoader,
        suite: new Ed25519Signature2020({signer})
      });
      // modify the credential after issuance
      verifiableCredential.credentialSubject.id = 'did:example:other';

      const presentation = vc.createPresentation({
        holder: capabilityAgent.id,
        id: 'urn:uuid:3e793029-d699-4096-8e74-5ebd956c3137'
      });
      presentation.verifiableCredential = verifiableCredential;

      // get challenge from verifier
      const {data: {challenge}} = await helpers.createChallenge(
        {capabilityAgent, verifierId});

      const domain = 'rp.example';
      await vc.signPresentation({
        presentation,
        suite: new Ed25519Signature2020({signer}),
        challenge,
        domain,
        documentLoader: brDocLoader
      });

      const envelopedPresentation = await helpers.envelopePresentation({
        verifiablePresentation: presentation,
        challenge,
        domain,
        signer
      });

      let error;
      let result;
      try {
        const zcapClient = helpers.createZcapClient({capabilityAgent});
        result = await zcapClient.write({
          url: `${verifierId}/presentations/verify`,
          capability: rootZcap,
          json: {
            options: {
              challenge,
              domain,
              checks: ['proof']
            },
            verifiablePresentation: envelopedPresentation
          }
        });
      } catch(e) {
        error = e;
      }
      should.exist(error);
      should.not.exist(result);
      should.exist(error.data.verified);
      error.data.verified.should.equal(false);
      // the presentation proofs verify; only the credential fails
      error.data.presentationResult.verified.should.equal(true);
      error.data.credentialResults.should.have.length(1);
      error.data.credentialResults[0].verified.should.equal(false);
    });
    it('verifies a valid presentation w/oauth2 w/root scope', async () => {
      // get signing key
      const {methodFor} = await didKeyDriver.generate();
      const signingKey = methodFor({purpose: 'assertionMethod'});
      const suite = new Ed25519Signature2020({key: signingKey});

      const verifiableCredential = structuredClone(mockCredential);
      const presentation = vc.createPresentation({
        holder: 'did:test:foo',
        id: 'urn:uuid:3e793029-d699-4096-8e74-5ebd956c3137',
        verifiableCredential
      });

      // get challenge from verifier
      const configId = oauth2VerifierConfig.id;
      const accessToken = await helpers.getOAuth2AccessToken(
        {configId, action: 'write', target: '/challenges'});
      const {data: {challenge}} = await helpers.createChallenge(
        {verifierId: configId, accessToken});

      await vc.signPresentation({
        presentation,
        suite,
        challenge,
        documentLoader: brDocLoader
      });

      let error;
      let result;
      try {
        const url = `${configId}/presentations/verify`;
        const accessToken = await helpers.getOAuth2AccessToken(
          {configId, action: 'write', target: '/'});
        result = await httpClient.post(url, {
          agent,
          headers: {authorization: `Bearer ${accessToken}`},
          json: {
            options: {
              challenge,
              checks: ['proof']
            },
            verifiablePresentation: presentation
          }
        });
      } catch(e) {
        error = e;
      }
      assertNoError(error);
      should.exist(result.data.checks);
      const {checks} = result.data;
      checks.should.be.an('array');
      checks.should.have.length(1);
      checks[0].should.be.a('string');
      checks[0].should.equal('proof');
      should.exist(result.data.verified);
      result.data.verified.should.be.a('boolean');
      result.data.verified.should.equal(true);
      should.exist(result.data.presentationResult);
      result.data.presentationResult.should.be.an('object');
      should.exist(result.data.presentationResult.verified);
      result.data.presentationResult.verified.should.be.a('boolean');
      result.data.presentationResult.verified.should.equal(true);
      should.exist(result.data.credentialResults);
      const {data: {credentialResults}} = result;
      credentialResults.should.be.an('array');
      credentialResults.should.have.length(1);
      const [credentialResult] = credentialResults;
      should.exist(credentialResult.verified);
      credentialResult.verified.should.be.a('boolean');
      credentialResult.verified.should.equal(true);
    });
    it('verifies a valid presentation w/oauth2 w/vps scope', async () => {
      // get signing key
      const {methodFor} = await didKeyDriver.generate();
      const signingKey = methodFor({purpose: 'assertionMethod'});
      const suite = new Ed25519Signature2020({key: signingKey});

      const verifiableCredential = structuredClone(mockCredential);
      const presentation = vc.createPresentation({
        holder: 'did:test:foo',
        id: 'urn:uuid:3e793029-d699-4096-8e74-5ebd956c3137',
        verifiableCredential
      });

      // get challenge from verifier
      const configId = oauth2VerifierConfig.id;
      const accessToken = await helpers.getOAuth2AccessToken(
        {configId, action: 'write', target: '/challenges'});
      const {data: {challenge}} = await helpers.createChallenge(
        {verifierId: configId, accessToken});

      await vc.signPresentation({
        presentation,
        suite,
        challenge,
        documentLoader: brDocLoader
      });

      let error;
      let result;
      try {
        const url = `${configId}/presentations/verify`;
        const accessToken = await helpers.getOAuth2AccessToken(
          {configId, action: 'write', target: '/presentations'});
        result = await httpClient.post(url, {
          agent,
          headers: {authorization: `Bearer ${accessToken}`},
          json: {
            options: {
              challenge,
              checks: ['proof']
            },
            verifiablePresentation: presentation
          }
        });
      } catch(e) {
        error = e;
      }
      assertNoError(error);
      should.exist(result.data.checks);
      const {checks} = result.data;
      checks.should.be.an('array');
      checks.should.have.length(1);
      checks[0].should.be.a('string');
      checks[0].should.equal('proof');
      should.exist(result.data.verified);
      result.data.verified.should.be.a('boolean');
      result.data.verified.should.equal(true);
      should.exist(result.data.presentationResult);
      result.data.presentationResult.should.be.an('object');
      should.exist(result.data.presentationResult.verified);
      result.data.presentationResult.verified.should.be.a('boolean');
      result.data.presentationResult.verified.should.equal(true);
      should.exist(result.data.credentialResults);
      const {data: {credentialResults}} = result;
      credentialResults.should.be.an('array');
      credentialResults.should.have.length(1);
      const [credentialResult] = credentialResults;
      should.exist(credentialResult.verified);
      credentialResult.verified.should.be.a('boolean');
      credentialResult.verified.should.equal(true);
    });
    it('verifies a valid presentation w/oauth2 w/targeted scope',
      async () => {
      // get signing key
        const {methodFor} = await didKeyDriver.generate();
        const signingKey = methodFor({purpose: 'assertionMethod'});
        const suite = new Ed25519Signature2020({key: signingKey});

        const verifiableCredential = structuredClone(mockCredential);
        const presentation = vc.createPresentation({
          holder: 'did:test:foo',
          id: 'urn:uuid:3e793029-d699-4096-8e74-5ebd956c3137',
          verifiableCredential
        });

        // get challenge from verifier
        const configId = oauth2VerifierConfig.id;
        const accessToken = await helpers.getOAuth2AccessToken(
          {configId, action: 'write', target: '/challenges'});
        const {data: {challenge}} = await helpers.createChallenge(
          {verifierId: configId, accessToken});

        await vc.signPresentation({
          presentation,
          suite,
          challenge,
          documentLoader: brDocLoader
        });

        let error;
        let result;
        try {
          const url = `${configId}/presentations/verify`;
          const accessToken = await helpers.getOAuth2AccessToken(
            {configId, action: 'write', target: '/presentations/verify'});
          result = await httpClient.post(url, {
            agent,
            headers: {authorization: `Bearer ${accessToken}`},
            json: {
              options: {
                challenge,
                checks: ['proof']
              },
              verifiablePresentation: presentation
            }
          });
        } catch(e) {
          error = e;
        }
        assertNoError(error);
        should.exist(result.data.checks);
        const {checks} = result.data;
        checks.should.be.an('array');
        checks.should.have.length(1);
        checks[0].should.be.a('string');
        checks[0].should.equal('proof');
        should.exist(result.data.verified);
        result.data.verified.should.be.a('boolean');
        result.data.verified.should.equal(true);
        should.exist(result.data.presentationResult);
        result.data.presentationResult.should.be.an('object');
        should.exist(result.data.presentationResult.verified);
        result.data.presentationResult.verified.should.be.a('boolean');
        result.data.presentationResult.verified.should.equal(true);
        should.exist(result.data.credentialResults);
        const {data: {credentialResults}} = result;
        credentialResults.should.be.an('array');
        credentialResults.should.have.length(1);
        const [credentialResult] = credentialResults;
        should.exist(credentialResult.verified);
        credentialResult.verified.should.be.a('boolean');
        credentialResult.verified.should.equal(true);
      });
    it('fails to verify a valid presentation w/bad action scope',
      async () => {
      // get signing key
        const {methodFor} = await didKeyDriver.generate();
        const signingKey = methodFor({purpose: 'assertionMethod'});
        const suite = new Ed25519Signature2020({key: signingKey});

        const verifiableCredential = structuredClone(mockCredential);
        const presentation = vc.createPresentation({
          holder: 'did:test:foo',
          id: 'urn:uuid:3e793029-d699-4096-8e74-5ebd956c3137',
          verifiableCredential
        });

        // get challenge from verifier
        const configId = oauth2VerifierConfig.id;
        const accessToken = await helpers.getOAuth2AccessToken(
          {configId, action: 'write', target: '/challenges'});
        const {data: {challenge}} = await helpers.createChallenge(
          {verifierId: configId, accessToken});

        await vc.signPresentation({
          presentation,
          suite,
          challenge,
          documentLoader: brDocLoader
        });

        let error;
        let result;
        try {
          const url = `${configId}/presentations/verify`;
          const accessToken = await helpers.getOAuth2AccessToken(
            // wrong action: `read`
            {configId, action: 'read', target: '/'});
          result = await httpClient.post(url, {
            agent,
            headers: {authorization: `Bearer ${accessToken}`},
            json: {
              options: {
                challenge,
                checks: ['proof']
              },
              verifiablePresentation: presentation
            }
          });
        } catch(e) {
          error = e;
        }
        should.exist(error);
        should.not.exist(result);
        error.status.should.equal(403);
        error.data.type.should.equal('NotAllowedError');
        should.exist(error.data.cause);
        should.exist(error.data.cause.details);
        should.exist(error.data.cause.details.code);
        error.data.cause.details.code.should.equal(
          'ERR_JWT_CLAIM_VALIDATION_FAILED');
        should.exist(error.data.cause.details.claim);
        error.data.cause.details.claim.should.equal('scope');
      });
    it('fails to verify a valid presentation w/bad path scope',
      async () => {
      // get signing key
        const {methodFor} = await didKeyDriver.generate();
        const signingKey = methodFor({purpose: 'assertionMethod'});
        const suite = new Ed25519Signature2020({key: signingKey});

        const verifiableCredential = structuredClone(mockCredential);
        const presentation = vc.createPresentation({
          holder: 'did:test:foo',
          id: 'urn:uuid:3e793029-d699-4096-8e74-5ebd956c3137',
          verifiableCredential
        });

        // get challenge from verifier
        const configId = oauth2VerifierConfig.id;
        const accessToken = await helpers.getOAuth2AccessToken(
          {configId, action: 'write', target: '/challenges'});
        const {data: {challenge}} = await helpers.createChallenge(
          {verifierId: configId, accessToken});

        await vc.signPresentation({
          presentation,
          suite,
          challenge,
          documentLoader: brDocLoader
        });

        let error;
        let result;
        try {
          const url = `${configId}/presentations/verify`;
          const accessToken = await helpers.getOAuth2AccessToken(
            // wrong path: `/foo`
            {configId, action: 'write', target: '/foo'});
          result = await httpClient.post(url, {
            agent,
            headers: {authorization: `Bearer ${accessToken}`},
            json: {
              options: {
                challenge,
                checks: ['proof']
              },
              verifiablePresentation: presentation
            }
          });
        } catch(e) {
          error = e;
        }
        should.exist(error);
        should.not.exist(result);
        error.status.should.equal(403);
        error.data.type.should.equal('NotAllowedError');
        should.exist(error.data.cause);
        should.exist(error.data.cause.details);
        should.exist(error.data.cause.details.code);
        error.data.cause.details.code.should.equal(
          'ERR_JWT_CLAIM_VALIDATION_FAILED');
        should.exist(error.data.cause.details.claim);
        error.data.cause.details.claim.should.equal('scope');
      });
    it('returns an error if bad challenge is specified', async () => {
      // get signing key
      const {methodFor} = await didKeyDriver.generate();
      const signingKey = methodFor({purpose: 'assertionMethod'});
      const suite = new Ed25519Signature2020({key: signingKey});

      const verifiableCredential = structuredClone(mockCredential);
      const presentation = vc.createPresentation({
        holder: 'urn:uuid:c8d4f2d0-11ea-4603-8b8b-fb24fa6b29c0',
        id: 'urn:uuid:3e793029-d699-4096-8e74-5ebd956c3137',
        verifiableCredential
      });

      // expired / bad challenge
      const challenge = 'z1A9b6RjuUzVWC3VcvsFX5fPb';

      await vc.signPresentation({
        presentation, suite, challenge, documentLoader: brDocLoader
      });

      let error;
      let result;
      try {
        const zcapClient = helpers.createZcapClient({capabilityAgent});
        result = await zcapClient.write({
          url: `${verifierId}/presentations/verify`,
          capability: rootZcap,
          json: {
            options: {
              challenge,
              // check challenge via verifier challenge management
              checks: ['proof', 'challenge']
            },
            verifiablePresentation: presentation
          }
        });
      } catch(e) {
        error = e;
      }
      should.exist(error);
      should.exist(error.data);
      should.not.exist(result);
      error.data.should.be.an('object');
      error.data.verified.should.be.a('boolean');
      error.data.verified.should.equal(false);
      error.data.error.message.should.equal(
        'Invalid or expired challenge.');
      error.data.error.name.should.equal('DataError');
    });
    it('should pass if unmanaged challenge is specified', async () => {
      // get signing key
      const {methodFor} = await didKeyDriver.generate();
      const signingKey = methodFor({purpose: 'assertionMethod'});
      const suite = new Ed25519Signature2020({key: signingKey});

      const verifiableCredential = structuredClone(mockCredential);
      const presentation = vc.createPresentation({
        holder: 'urn:uuid:c8d4f2d0-11ea-4603-8b8b-fb24fa6b29c0',
        id: 'urn:uuid:3e793029-d699-4096-8e74-5ebd956c3137',
        verifiableCredential
      });

      // unmanaged challenge
      const challenge = '677bb7db-3e60-45c2-b3a0-e61e88b0b5d4';

      await vc.signPresentation({
        presentation, suite, challenge, documentLoader: brDocLoader
      });

      let error;
      let result;
      try {
        const zcapClient = helpers.createZcapClient({capabilityAgent});
        result = await zcapClient.write({
          url: `${verifierId}/presentations/verify`,
          capability: rootZcap,
          json: {
            options: {
              challenge,
              // do not include `challenge` in checks to do local challenge
              // management
              checks: ['proof']
            },
            verifiablePresentation: presentation
          }
        });
      } catch(e) {
        error = e;
      }
      assertNoError(error);
      should.exist(result.data.checks);
      const {checks} = result.data;
      checks.should.be.an('array');
      checks.should.have.length(1);
      checks[0].should.be.a('string');
      checks[0].should.equal('proof');
      should.exist(result.data.verified);
      result.data.verified.should.be.a('boolean');
      result.data.verified.should.equal(true);
      should.exist(result.data.presentationResult);
      result.data.presentationResult.should.be.an('object');
      should.exist(result.data.presentationResult.verified);
      result.data.presentationResult.verified.should.be.a('boolean');
      result.data.presentationResult.verified.should.equal(true);
      should.exist(result.data.credentialResults);
      const {data: {credentialResults}} = result;
      credentialResults.should.be.an('array');
      credentialResults.should.have.length(1);
      const [credentialResult] = credentialResults;
      should.exist(credentialResult.verified);
      credentialResult.verified.should.be.a('boolean');
      credentialResult.verified.should.equal(true);
    });
    it('returns an error if challenge is not specified', async () => {
      // get signing key
      const {methodFor} = await didKeyDriver.generate();
      const signingKey = methodFor({purpose: 'assertionMethod'});
      const suite = new Ed25519Signature2020({key: signingKey});

      const verifiableCredential = structuredClone(mockCredential);
      const presentation = vc.createPresentation({
        holder: 'urn:uuid:c8d4f2d0-11ea-4603-8b8b-fb24fa6b29c0',
        id: 'urn:uuid:3e793029-d699-4096-8e74-5ebd956c3137',
        verifiableCredential
      });

      // get challenge from verifier
      const {data: {challenge}} = await helpers.createChallenge(
        {capabilityAgent, verifierId});

      await vc.signPresentation({
        presentation, suite, challenge, documentLoader: brDocLoader
      });

      let error;
      let result;
      try {
        const zcapClient = helpers.createZcapClient({capabilityAgent});
        result = await zcapClient.write({
          url: `${verifierId}/presentations/verify`,
          capability: rootZcap,
          json: {
            options: {
              // intentionally omit challenge
              checks: ['proof']
            },
            verifiablePresentation: presentation
          }
        });
      } catch(e) {
        error = e;
      }
      should.exist(error);
      should.exist(error.data);
      should.not.exist(result);
      error.data.should.be.an('object');
      error.data.verified.should.be.a('boolean');
      error.data.verified.should.equal(false);
      error.data.error.message.should.equal(
        '"options.challenge" is required.');
      error.data.error.name.should.equal('TypeError');
    });
    it('does not verify a presentation with a bad credential', async () => {
      // get signing key
      const {methodFor} = await didKeyDriver.generate();
      const signingKey = methodFor({purpose: 'assertionMethod'});
      const suite = new Ed25519Signature2020({key: signingKey});

      const badCredential = structuredClone(mockCredential);
      // change the degree name
      badCredential.credentialSubject.degree.name =
        'Bachelor of Science in Nursing';
      const presentation = vc.createPresentation({
        id: 'urn:uuid:3e793029-d699-4096-8e74-5ebd956c3137',
        verifiableCredential: badCredential
      });

      // get challenge from verifier
      const {data: {challenge}} = await helpers.createChallenge(
        {capabilityAgent, verifierId});

      await vc.signPresentation({
        presentation, suite, challenge, documentLoader: brDocLoader
      });

      let error;
      let result;
      try {
        const zcapClient = helpers.createZcapClient({capabilityAgent});
        result = await zcapClient.write({
          url: `${verifierId}/presentations/verify`,
          capability: rootZcap,
          json: {
            options: {
              challenge,
              checks: ['proof']
            },
            verifiablePresentation: presentation
          }
        });
      } catch(e) {
        error = e;
      }
      should.exist(error);
      should.not.exist(result);
      should.exist(error.data.checks);
      const {checks} = error.data;
      checks.should.be.an('array');
      checks.should.have.length(1);
      checks[0].should.be.an('object');
      checks[0].check.should.eql(['proof']);
      should.exist(error.data.verified);
      error.data.verified.should.be.a('boolean');
      error.data.verified.should.equal(false);
      should.exist(error.data.error);
      error.data.error.errors.should.be.an('array');
      error.data.error.errors.should.have.length(1);
      error.data.error.name.should.equal('VerificationError');
      const e = error.data.error.errors[0];
      e.should.be.an('object');
      should.exist(e.name);
      e.message.should.equal('Invalid signature.');
    });
  });
});
