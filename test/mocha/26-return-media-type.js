/*!
 * Copyright (c) 2026 Digital Bazaar, Inc.
 */
import * as bedrock from '@bedrock/core';
import * as helpers from './helpers.js';
import * as vc from '@digitalbazaar/vc';
import {
  applyReturnMapping, resolveReturnMediaType
} from '@bedrock/vc-verifier/lib/returnMappings.js';
import {driver as _didKeyDriver} from '@digitalbazaar/did-method-key';
import {agent} from '@bedrock/https-agent';
import {documentLoader as brDocLoader} from '@bedrock/jsonld-document-loader';
import {CapabilityAgent} from '@digitalbazaar/webkms-client';
import {createRequire} from 'node:module';
import {Ed25519Signature2020} from '@digitalbazaar/ed25519-signature-2020';
import {httpClient} from '@digitalbazaar/http-client';
import {registerReturnMapping} from '@bedrock/vc-verifier';

import {mockData} from './mock.data.js';

const require = createRequire(import.meta.url);

const {baseUrl} = mockData;
const serviceType = 'vc-verifier';
const didKeyDriver = _didKeyDriver();

const mockCredentials = require('./mock-credentials.json');

const RETURN_MEDIA_TYPE_NOT_APPLIED =
  'tag:digitalbazaar.com,2026:vc-verifier:return-media-type-not-applied';

// test-only return mappings; each adds a marker naming its media type to a
// copy of the payload
const markWith = marker => async ({payload}) => {
  payload.mappingMarker = marker;
  return payload;
};
// applies to payloads that are not in an envelope (Data Integrity)
const notEnveloped = [
  {kind: 'credential', mediaType: 'application/vc'},
  {kind: 'presentation', mediaType: 'application/vp'}
];
registerReturnMapping({
  returnMediaType: 'application/test-marker',
  appliesTo: notEnveloped, map: markWith('application/test-marker')
});
registerReturnMapping({
  returnMediaType: 'application/test-other-marker',
  appliesTo: notEnveloped,
  map: markWith('application/test-other-marker')
});
registerReturnMapping({
  returnMediaType: 'application/test-vc-only',
  appliesTo: [{mediaType: 'application/vc'}],
  map: markWith('application/test-vc-only')
});
// uses the function form of `appliesTo`
registerReturnMapping({
  returnMediaType: 'application/test-function',
  appliesTo: ({payload, kind}) =>
    kind === 'credential' && payload.id === 'urn:test:function',
  map: markWith('application/test-function')
});
registerReturnMapping({
  returnMediaType: 'application/test-jwt-only',
  appliesTo: [{mediaType: 'application/jwt'}],
  map: markWith('application/test-jwt-only')
});
registerReturnMapping({
  returnMediaType: 'application/test-throws',
  appliesTo: [{}],
  async map() {
    throw new Error('Mapping failed.');
  }
});
registerReturnMapping({
  returnMediaType: 'application/test-throws-public',
  appliesTo: [{}],
  async map() {
    throw new bedrock.util.BedrockError('Unsupported document.', {
      name: 'NotSupportedError',
      details: {public: true}
    });
  }
});
registerReturnMapping({
  returnMediaType: 'application/test-returns-nothing',
  appliesTo: [{}],
  async map() {}
});
registerReturnMapping({
  returnMediaType: 'application/test-returns-string',
  appliesTo: [{}],
  async map() {
    return 'not a credential';
  }
});
registerReturnMapping({
  returnMediaType: 'application/test-applies-to-throws',
  appliesTo() {
    throw new Error('Matcher failed.');
  },
  map: markWith('application/test-applies-to-throws')
});
// several mappings to one media type
for(const [mediaType, marker] of [
  ['application/vc', 'first'],
  ['application/jwt', 'second'],
  ['application/jwt', 'third']
]) {
  registerReturnMapping({
    returnMediaType: 'application/test-shared',
    appliesTo: [{mediaType}],
    map: markWith(marker)
  });
}

describe('return media type', () => {
  describe('registerReturnMapping', () => {
    it('rejects invalid options', () => {
      const map = markWith('x');
      const cases = [
        {appliesTo: [], map},
        {returnMediaType: '', appliesTo: [], map},
        {returnMediaType: 'application/test-invalid', appliesTo: {}, map},
        {returnMediaType: 'application/test-invalid', appliesTo: []}
      ];
      for(const options of cases) {
        let error;
        try {
          registerReturnMapping(options);
        } catch(e) {
          error = e;
        }
        should.exist(error);
        error.should.be.instanceOf(TypeError);
      }
    });
  });

  describe('resolveReturnMediaType', () => {
    it('uses the request option over the instance default', () => {
      resolveReturnMediaType({
        config: {verifyOptions: {returnMediaType: 'a'}},
        options: {returnMediaType: 'b'}
      }).should.equal('b');
    });

    it('uses the instance default when the request has none', () => {
      resolveReturnMediaType({
        config: {verifyOptions: {returnMediaType: 'a'}}, options: {}
      }).should.equal('a');
    });

    it('returns undefined when neither is set', () => {
      should.not.exist(resolveReturnMediaType({config: {}, options: {}}));
    });
  });

  describe('applyReturnMapping', () => {
    it('maps a copy of the payload', async () => {
      const payload = {id: 'urn:test:1'};
      const result = await applyReturnMapping({
        returnMediaType: 'application/test-marker', payload, kind: 'credential',
        mediaType: 'application/vc'
      });
      result.should.eql({
        payload: {id: 'urn:test:1', mappingMarker: 'application/test-marker'}
      });
      // the input payload is not changed
      payload.should.eql({id: 'urn:test:1'});
    });

    it('matches on kind and media type', async () => {
      const payload = {id: 'urn:test:1'};
      const vp = await applyReturnMapping({
        returnMediaType: 'application/test-marker',
        payload, kind: 'presentation',
        mediaType: 'application/vp'
      });
      vp.payload.mappingMarker.should.equal('application/test-marker');
      // `test-marker` does not apply to a credential w/`application/vp`
      const mismatch = await applyReturnMapping({
        returnMediaType: 'application/test-marker', payload, kind: 'credential',
        mediaType: 'application/vp'
      });
      mismatch.should.eql({payload});
    });

    it('applies an appliesTo function', async () => {
      const applied = await applyReturnMapping({
        returnMediaType: 'application/test-function',
        payload: {id: 'urn:test:function'},
        kind: 'credential', mediaType: 'application/vc'
      });
      applied.payload.mappingMarker.should.equal('application/test-function');
      const payload = {id: 'urn:test:1'};
      const notApplied = await applyReturnMapping({
        returnMediaType: 'application/test-function',
        payload, kind: 'credential',
        mediaType: 'application/vc'
      });
      notApplied.should.eql({payload});
    });

    it('matches on media type', async () => {
      const payload = {id: 'urn:test:1'};
      const result = await applyReturnMapping({
        returnMediaType: 'application/test-jwt-only',
        payload, kind: 'presentation',
        mediaType: 'application/jwt'
      });
      result.payload.mappingMarker.should.equal('application/test-jwt-only');
    });

    it('returns a payload it does not apply to unchanged', async () => {
      const payload = {id: 'urn:test:1'};
      const result = await applyReturnMapping({
        returnMediaType: 'application/test-jwt-only',
        payload, kind: 'credential'
      });
      result.should.eql({payload});
    });

    it('returns problem details when the mapping fails', async () => {
      const payload = {id: 'urn:test:1'};
      const result = await applyReturnMapping({
        returnMediaType: 'application/test-throws', payload, kind: 'credential'
      });
      result.should.eql({
        payload,
        problemDetails: {
          type: RETURN_MEDIA_TYPE_NOT_APPLIED,
          title: 'Return media type not applied',
          detail: 'Mapping to media type "application/test-throws" failed.'
        }
      });
    });

    it('returns the message of a public mapping error', async () => {
      const payload = {id: 'urn:test:1'};
      const result = await applyReturnMapping({
        returnMediaType: 'application/test-throws-public',
        payload, kind: 'credential'
      });
      result.payload.should.equal(payload);
      result.problemDetails.detail.should.equal(
        '"application/test-throws-public": Unsupported document.');
    });

    it('returns problem details when the mapping returns nothing',
      async () => {
        const payload = {id: 'urn:test:1'};
        const result = await applyReturnMapping({
          returnMediaType: 'application/test-returns-nothing',
          payload, kind: 'credential'
        });
        result.should.eql({
          payload,
          problemDetails: {
            type: RETURN_MEDIA_TYPE_NOT_APPLIED,
            title: 'Return media type not applied',
            detail: '"application/test-returns-nothing": mapping returned no ' +
              'payload.'
          }
        });
      });

    it('returns problem details when the mapping returns a non-object',
      async () => {
        const payload = {id: 'urn:test:1'};
        const result = await applyReturnMapping({
          returnMediaType: 'application/test-returns-string',
          payload, kind: 'credential'
        });
        result.payload.should.equal(payload);
        result.problemDetails.detail.should.equal(
          '"application/test-returns-string": mapping returned no payload.');
      });

    it('returns problem details when appliesTo throws', async () => {
      const payload = {id: 'urn:test:1'};
      const result = await applyReturnMapping({
        returnMediaType: 'application/test-applies-to-throws',
        payload, kind: 'credential'
      });
      result.payload.should.equal(payload);
      result.problemDetails.type.should.equal(RETURN_MEDIA_TYPE_NOT_APPLIED);
      result.problemDetails.detail.should.equal(
        'Mapping to media type "application/test-applies-to-throws" failed.');
    });

    it('uses the first registered mapping that applies', async () => {
      for(const [mediaType, marker] of [
        ['application/vc', 'first'], ['application/jwt', 'second']
      ]) {
        const result = await applyReturnMapping({
          returnMediaType: 'application/test-shared',
          payload: {id: 'urn:test:1'},
          kind: 'credential',
          mediaType
        });
        result.payload.mappingMarker.should.equal(marker);
      }
    });

    it('returns a payload already in the media type unchanged', async () => {
      const decoded = {type: ['VerifiableCredential']};
      const enveloped = {type: 'EnvelopedVerifiableCredential'};
      for(const [returnMediaType, payload, mediaType] of [
        ['application/vc', decoded, 'application/vc'],
        // sent as a VC-JWT; returned in its decoded form
        ['application/vc', decoded, 'application/jwt'],
        ['application/test-envelope', enveloped, 'application/test-envelope']
      ]) {
        const result = await applyReturnMapping({
          returnMediaType, payload, kind: 'credential', mediaType
        });
        result.should.eql({payload});
      }
    });

    it('returns problem details when only the envelope that was sent is in ' +
      'the media type', async () => {
      const payload = {type: ['VerifiableCredential']};
      const result = await applyReturnMapping({
        returnMediaType: 'application/test-envelope',
        payload,
        kind: 'credential',
        mediaType: 'application/test-envelope'
      });
      result.payload.should.equal(payload);
      result.problemDetails.type.should.equal(RETURN_MEDIA_TYPE_NOT_APPLIED);
    });

    it('returns problem details when there is no mapping', async () => {
      const payload = {id: 'urn:test:1'};
      const result = await applyReturnMapping({
        returnMediaType: 'application/test-unknown',
        payload, kind: 'credential',
        mediaType: 'application/vc'
      });
      result.should.eql({
        payload,
        problemDetails: {
          type: RETURN_MEDIA_TYPE_NOT_APPLIED,
          title: 'Return media type not applied',
          detail: 'No mapping to media type "application/test-unknown".'
        }
      });
    });
  });

  describe('verify APIs', () => {
    let capabilityAgent;
    let verifierId;
    let rootZcap;
    let defaultVerifierId;
    let defaultRootZcap;
    let zcaps;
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
      zcaps = {};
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
      const verifierConfig = await helpers.createConfig(
        {capabilityAgent, zcaps});
      verifierId = verifierConfig.id;
      rootZcap = `urn:zcap:root:${encodeURIComponent(verifierId)}`;

      // create verifier instance w/a default return media type
      const defaultVerifierConfig = await helpers.createConfig({
        capabilityAgent, zcaps,
        configOptions: {
          verifyOptions: {returnMediaType: 'application/test-marker'}
        }
      });
      defaultVerifierId = defaultVerifierConfig.id;
      defaultRootZcap =
        `urn:zcap:root:${encodeURIComponent(defaultVerifierId)}`;
    });

    const verifyWith = async ({
      options, verifiableCredential, id = verifierId, capability = rootZcap
    }) => {
      const zcapClient = helpers.createZcapClient({capabilityAgent});
      return zcapClient.write({
        url: `${id}/credentials/verify`,
        capability,
        json: {options, verifiableCredential}
      });
    };
    // signs a presentation of mockCredentials[0] with a fresh challenge
    const signedPresentation = async () => {
      const {data: {challenge}} = await helpers.createChallenge(
        {capabilityAgent, verifierId});
      const {methodFor} = await didKeyDriver.generate();
      const signingKey = methodFor({purpose: 'assertionMethod'});
      const suite = new Ed25519Signature2020({key: signingKey});
      const presentation = vc.createPresentation({
        holder: 'did:test:foo',
        id: 'urn:uuid:3e793029-d699-4096-8e74-5ebd956c3137',
        verifiableCredential: structuredClone(mockCredentials[0])
      });
      await vc.signPresentation({
        presentation, suite, challenge, documentLoader: brDocLoader
      });
      return {challenge, presentation};
    };
    const verifyPresentationWith = async ({
      options, presentation, id = verifierId, capability = rootZcap
    }) => {
      const zcapClient = helpers.createZcapClient({capabilityAgent});
      return zcapClient.write({
        url: `${id}/presentations/verify`,
        capability,
        json: {options, verifiablePresentation: presentation}
      });
    };
    const v1Options = ({returnMediaType, returnCredential = true} = {}) => ({
      checks: ['proof'],
      responseFormat: 'vcalm-v1',
      returnCredential,
      ...(returnMediaType !== undefined && {returnMediaType})
    });

    it('applies a request return media type to a credential', async () => {
      const {data} = await verifyWith({
        options: v1Options({returnMediaType: 'application/test-marker'}),
        verifiableCredential: mockCredentials[0]
      });
      data.verified.should.equal(true);
      data.credential.should.eql({
        ...mockCredentials[0], mappingMarker: 'application/test-marker'
      });
      data.should.not.have.property('problemDetails');
    });

    it('applies a request return media type to a presentation', async () => {
      const {challenge, presentation} = await signedPresentation();
      const {data} = await verifyPresentationWith({
        options: {
          challenge,
          checks: ['proof'],
          responseFormat: 'vcalm-v1',
          returnPresentation: true,
          returnMediaType: 'application/test-marker'
        },
        presentation
      });
      data.verified.should.equal(true);
      data.verifiablePresentation.should.eql({
        ...presentation, mappingMarker: 'application/test-marker'
      });
      data.should.not.have.property('problemDetails');
    });

    it('applies the instance default return media type', async () => {
      const {data} = await verifyWith({
        options: v1Options(),
        verifiableCredential: mockCredentials[0],
        id: defaultVerifierId,
        capability: defaultRootZcap
      });
      data.verified.should.equal(true);
      data.credential.mappingMarker.should.equal('application/test-marker');
    });

    it('uses the request option over the instance default', async () => {
      const {data} = await verifyWith({
        options: v1Options({returnMediaType: 'application/test-other-marker'}),
        verifiableCredential: mockCredentials[0],
        id: defaultVerifierId,
        capability: defaultRootZcap
      });
      data.verified.should.equal(true);
      data.credential.mappingMarker.should.equal(
        'application/test-other-marker');
    });

    it('returns the payload unchanged when no mapping applies',
      async () => {
        const {data} = await verifyWith({
          options: v1Options({returnMediaType: 'application/test-jwt-only'}),
          verifiableCredential: mockCredentials[0]
        });
        data.verified.should.equal(true);
        data.credential.should.eql(mockCredentials[0]);
        data.should.not.have.property('problemDetails');
      });

    it('returns the original payload with problemDetails for an unknown ' +
      'return media type', async () => {
      const {data, status} = await verifyWith({
        options: v1Options({returnMediaType: 'application/test-unknown'}),
        verifiableCredential: mockCredentials[0]
      });
      status.should.equal(200);
      data.verified.should.equal(true);
      data.credential.should.eql(mockCredentials[0]);
      data.problemDetails.should.eql([{
        type: RETURN_MEDIA_TYPE_NOT_APPLIED,
        title: 'Return media type not applied',
        detail: 'No mapping to media type "application/test-unknown".'
      }]);
    });

    it('rejects a non-string return media type', async () => {
      let error;
      try {
        await verifyWith({
          options: v1Options({returnMediaType: 1}),
          verifiableCredential: mockCredentials[0]
        });
      } catch(e) {
        error = e;
      }
      should.exist(error);
      error.status.should.equal(400);
      error.data.name.should.equal('ValidationError');
    });

    it('rejects a non-string presentation return media type', async () => {
      const {challenge, presentation} = await signedPresentation();
      let error;
      try {
        await verifyPresentationWith({
          options: {
            challenge,
            checks: ['proof'],
            responseFormat: 'vcalm-v1',
            returnPresentation: true,
            returnMediaType: {}
          },
          presentation
        });
      } catch(e) {
        error = e;
      }
      should.exist(error);
      error.status.should.equal(400);
      error.data.name.should.equal('ValidationError');
    });

    it('applies an application/vc matcher to a Data Integrity credential',
      async () => {
        const {data} = await verifyWith({
          options: v1Options({returnMediaType: 'application/test-vc-only'}),
          verifiableCredential: mockCredentials[0]
        });
        data.verified.should.equal(true);
        data.credential.mappingMarker.should.equal('application/test-vc-only');
      });

    it('does not apply an application/vc matcher to a VC-JWT credential',
      async () => {
        let verifiableCredential = structuredClone(mockCredentials[0]);
        delete verifiableCredential.proof;
        const signer = capabilityAgent.getSigner();
        signer.algorithm = 'Ed25519';
        verifiableCredential.issuer = capabilityAgent.id;
        verifiableCredential = await helpers.envelopeCredential({
          verifiableCredential, signer
        });
        const {data} = await verifyWith({
          options: v1Options({returnMediaType: 'application/test-vc-only'}),
          verifiableCredential
        });
        data.verified.should.equal(true);
        data.credential.issuer.should.equal(capabilityAgent.id);
        data.credential.should.not.have.property('mappingMarker');
        data.should.not.have.property('problemDetails');
      });

    it('returns a decoded VC-JWT credential as application/vc',
      async () => {
        let verifiableCredential = structuredClone(mockCredentials[0]);
        delete verifiableCredential.proof;
        const signer = capabilityAgent.getSigner();
        signer.algorithm = 'Ed25519';
        verifiableCredential.issuer = capabilityAgent.id;
        verifiableCredential = await helpers.envelopeCredential({
          verifiableCredential, signer
        });
        const {data} = await verifyWith({
          options: v1Options({returnMediaType: 'application/vc'}),
          verifiableCredential
        });
        data.verified.should.equal(true);
        data.credential.issuer.should.equal(capabilityAgent.id);
        data.should.not.have.property('problemDetails');
      });

    it('is ignored when returnCredential is not provided', async () => {
      const {data} = await verifyWith({
        options: {
          checks: ['proof'],
          responseFormat: 'vcalm-v1',
          returnMediaType: 'application/test-marker'
        },
        verifiableCredential: mockCredentials[0]
      });
      data.verified.should.equal(true);
      data.credential.should.eql(mockCredentials[0]);
      data.should.not.have.property('problemDetails');
    });

    it('applies an application/jwt matcher to a VC-JWT credential',
      async () => {
        let verifiableCredential = structuredClone(mockCredentials[0]);
        delete verifiableCredential.proof;
        const signer = capabilityAgent.getSigner();
        signer.algorithm = 'Ed25519';
        verifiableCredential.issuer = capabilityAgent.id;
        verifiableCredential = await helpers.envelopeCredential({
          verifiableCredential, signer
        });
        const {data} = await verifyWith({
          options: v1Options({returnMediaType: 'application/test-jwt-only'}),
          verifiableCredential
        });
        data.verified.should.equal(true);
        data.credential.mappingMarker.should.equal('application/test-jwt-only');
      });

    it('rejects an instance w/a default return media type with no mapping',
      async () => {
        let error;
        try {
          await helpers.createConfig({
            capabilityAgent, zcaps,
            configOptions: {
              verifyOptions: {returnMediaType: 'application/test-unknown'}
            }
          });
        } catch(e) {
          error = e;
        }
        should.exist(error);
        error.status.should.equal(400);
        error.data.name.should.equal('DataError');
        error.data.message.should.equal('Configuration validation failed.');
        // the cause is set in `details` by the config route
        error.data.details.cause.message.should.equal(
          'No mapping to media type "application/test-unknown".');
      });

    it('rejects an instance update to a return media type with no mapping',
      async () => {
        const existingConfig = await helpers.getConfig(
          {id: defaultVerifierId, capabilityAgent});
        const newConfig = {
          ...existingConfig,
          sequence: existingConfig.sequence + 1,
          verifyOptions: {
            ...existingConfig.verifyOptions,
            returnMediaType: 'application/test-unknown'
          }
        };
        let error;
        try {
          const zcapClient = helpers.createZcapClient({capabilityAgent});
          await zcapClient.write({url: defaultVerifierId, json: newConfig});
        } catch(e) {
          error = e;
        }
        should.exist(error);
        error.status.should.equal(400);
        error.data.name.should.equal('DataError');
        error.data.message.should.equal(
          'No mapping to media type "application/test-unknown".');

        // a media type with a mapping is accepted
        const returnMediaType = 'application/test-other-marker';
        newConfig.verifyOptions.returnMediaType = returnMediaType;
        const zcapClient = helpers.createZcapClient({capabilityAgent});
        const {data} = await zcapClient.write(
          {url: defaultVerifierId, json: newConfig});
        data.verifyOptions.returnMediaType.should.equal(returnMediaType);
      });

    it('returns the original payload with problemDetails when the ' +
      'mapping fails', async () => {
      const {data, status} = await verifyWith({
        options: v1Options({returnMediaType: 'application/test-throws'}),
        verifiableCredential: mockCredentials[0]
      });
      status.should.equal(200);
      data.verified.should.equal(true);
      data.credential.should.eql(mockCredentials[0]);
      data.problemDetails.should.eql([{
        type: RETURN_MEDIA_TYPE_NOT_APPLIED,
        title: 'Return media type not applied',
        detail: 'Mapping to media type "application/test-throws" failed.'
      }]);
    });

    it('does not apply the return media type when verification fails',
      async () => {
        const credential = structuredClone(mockCredentials[0]);
        credential.credentialSubject.degree.name = 'Tampered Degree';
        let error;
        try {
          await verifyWith({
            options: v1Options({returnMediaType: 'application/test-marker'}),
            verifiableCredential: credential
          });
        } catch(e) {
          error = e;
        }
        should.exist(error);
        error.status.should.equal(400);
        error.data.verified.should.equal(false);
        // returned unmapped, and the mapping is not reported as failed
        error.data.credential.should.eql(credential);
        error.data.problemDetails.map(({type}) => type).should.not.include(
          RETURN_MEDIA_TYPE_NOT_APPLIED);
      });

    it('does not apply the return media type to a presentation that fails ' +
      'verification', async () => {
      const {challenge, presentation} = await signedPresentation();
      presentation.holder = 'did:test:tampered';
      let error;
      try {
        await verifyPresentationWith({
          options: {
            challenge,
            checks: ['proof'],
            responseFormat: 'vcalm-v1',
            returnPresentation: true,
            returnMediaType: 'application/test-marker'
          },
          presentation
        });
      } catch(e) {
        error = e;
      }
      should.exist(error);
      error.data.verified.should.equal(false);
      error.data.verifiablePresentation.should.eql(presentation);
    });

    it('applies the instance default return media type to a presentation',
      async () => {
        const {challenge, presentation} = await signedPresentation();
        const {data} = await verifyPresentationWith({
          id: defaultVerifierId,
          capability: defaultRootZcap,
          options: {
            challenge,
            checks: ['proof'],
            responseFormat: 'vcalm-v1',
            returnPresentation: true
          },
          presentation
        });
        data.verified.should.equal(true);
        data.verifiablePresentation.should.eql({
          ...presentation, mappingMarker: 'application/test-marker'
        });
      });

    for(const [title, returnMediaType, detail] of [
      ['a media type with no mapping', 'application/test-unknown',
        'No mapping to media type "application/test-unknown".'],
      ['a failing mapping', 'application/test-throws',
        'Mapping to media type "application/test-throws" failed.']
    ]) {
      it(`returns the presentation with problemDetails for ${title}`,
        async () => {
          const {challenge, presentation} = await signedPresentation();
          const {data, status} = await verifyPresentationWith({
            options: {
              challenge,
              checks: ['proof'],
              responseFormat: 'vcalm-v1',
              returnPresentation: true,
              returnMediaType
            },
            presentation
          });
          status.should.equal(200);
          data.verified.should.equal(true);
          data.verifiablePresentation.should.eql(presentation);
          data.problemDetails.should.eql([{
            type: RETURN_MEDIA_TYPE_NOT_APPLIED,
            title: 'Return media type not applied',
            detail
          }]);
        });
    }

    for(const [title, returnMediaType] of [
      ['an empty', ''], ['a too long', 'x'.repeat(257)]
    ]) {
      it(`rejects ${title} return media type`, async () => {
        let error;
        try {
          await verifyWith({
            options: v1Options({returnMediaType}),
            verifiableCredential: mockCredentials[0]
          });
        } catch(e) {
          error = e;
        }
        should.exist(error);
        error.status.should.equal(400);
        error.data.name.should.equal('ValidationError');
      });
    }

    it('ignores the return media type in the vcalm-v0 response', async () => {
      const {data: expected} = await verifyWith({
        options: {checks: ['proof'], returnCredential: true},
        verifiableCredential: mockCredentials[0]
      });
      const {data} = await verifyWith({
        options: {
          checks: ['proof'],
          returnCredential: true,
          returnMediaType: 'application/test-unknown'
        },
        verifiableCredential: mockCredentials[0]
      });
      data.should.eql(expected);
    });

    it('ignores it when returnCredential is false', async () => {
      const {data} = await verifyWith({
        options: v1Options({
          returnMediaType: 'application/test-unknown', returnCredential: false
        }),
        verifiableCredential: mockCredentials[0]
      });
      data.verified.should.equal(true);
      data.should.not.have.property('credential');
      data.should.not.have.property('problemDetails');
    });
  });
});
