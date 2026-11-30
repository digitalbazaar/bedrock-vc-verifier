/*!
 * Copyright (c) 2018-2026 Digital Bazaar, Inc.
 */
import * as vc from '@digitalbazaar/vc';
import {createCheckStatus} from './status.js';
import {createDocumentLoader} from './documentLoader.js';
import {createSuites} from './suites.js';

export async function verifyCredential({
  config, credential, options, checks
} = {}) {
  const documentLoader = await createDocumentLoader({config});
  const suite = createSuites({options});

  // only check credential status when option is set
  const checkStatus = checks.includes('credentialStatus') ?
    createCheckStatus({config}) : () => ({verified: true});

  const result = await vc.verifyCredential({
    credential,
    documentLoader,
    suite,
    checkStatus
  });
  // if proof should have been checked but wasn't due to an error,
  // try to run the check again within the VC's validity period
  const validDate = credential.validUntil ?? credential.validFrom ??
    credential.issuanceDate;
  if(result.error && !result.proof && result.results?.[0] &&
    typeof validDate === 'string') {
    const proofResult = await vc.verifyCredential({
      credential,
      documentLoader,
      suite,
      now: new Date(validDate),
      checkStatus
    });
    if(proofResult.verified) {
      // overlay original (failed) results on top of proof results
      result.results[0] = {
        ...proofResult.results[0],
        ...result.results?.[0],
        proofVerified: true
      };
    } else {
      if(!Array.isArray(result.error.errors)) {
        result.error.errors = [];
      }
      result.error.errors.push(proofResult.error);
      if(!result.results?.[0]) {
        result.results = [];
      }
      result.results[0] = {
        ...result.results[0],
        proofVerified: false
      };
    }
  }
  // ensure all proofs are verified in order to return `verified`
  let {verified} = result;
  verified = !!(verified && result?.results?.every(({verified}) => verified));
  return {...result, verified, credential};
}

export async function verifyPresentation({
  config, presentation, challenge, domain, checks
} = {}) {
  const verifyOptions = {
    challenge,
    domain,
    presentation,
    documentLoader: await createDocumentLoader({config}),
    suite: createSuites(),
    // a presentation without the "proof" check may be unsigned, but any
    // proofs it does carry must be verified
    unsignedPresentation: !checks.includes('proof') && !_hasProof(presentation),
    checkStatus: createCheckStatus({config}),
    includeCredentials: true
  };
  const result = await vc.verify(verifyOptions);

  // `vc.verify()` reports a presentation as verified when any one of its
  // proofs verifies; ensure all proofs are verified in order to return
  // `verified`, and report the failure like any other verification error
  const {presentationResult} = result;
  if(presentationResult?.verified &&
    presentationResult.results?.some(({verified}) => !verified)) {
    const error = new Error('Verification error.');
    error.name = 'VerificationError';
    error.errors = [new Error('Every proof on the presentation must verify.')];
    presentationResult.verified = false;
    presentationResult.error = error;
    result.verified = false;
    result.error = error;
  }
  return result;
}

function _hasProof(presentation) {
  return [].concat(presentation?.proof ?? []).length > 0;
}
