/*!
 * Copyright (c) 2022-2026 Digital Bazaar, Inc.
 */
import {schemas} from '@bedrock/validation';

const VC_CONTEXT_1 = 'https://www.w3.org/2018/credentials/v1';
const VC_CONTEXT_2 = 'https://www.w3.org/ns/credentials/v2';

const vcContext = {
  type: 'array',
  minItems: 1,
  // the first context must be the VC context
  items: [{
    oneOf: [{
      const: VC_CONTEXT_1
    }, {
      const: VC_CONTEXT_2
    }]
  }],
  // additional contexts maybe strings or objects
  additionalItems: {
    anyOf: [{type: 'string'}, {type: 'object'}]
  }
};

function idOrObjectWithId() {
  return {
    title: 'identifier or an object with an id',
    anyOf: [
      schemas.identifier(),
      {
        type: 'object',
        required: ['id'],
        additionalProperties: true,
        properties: {id: schemas.identifier()}
      }
    ]
  };
}

function verifiableCredential() {
  return {
    title: 'Verifiable Credential',
    type: 'object',
    required: [
      '@context',
      'credentialSubject',
      'issuer',
      'type'
    ],
    additionalProperties: true,
    properties: {
      '@context': vcContext,
      credentialSubject: {
        anyOf: [
          {type: 'object'},
          {type: 'array', minItems: 1, items: {type: 'object'}}
        ]
      },
      id: {
        type: 'string'
      },
      issuer: idOrObjectWithId(),
      type: {
        anyOf: [{
          const: 'VerifiableCredential'
        }, {
          type: 'array',
          minItems: 1,
          // this first type must be VerifiableCredential
          items: [
            {const: 'VerifiableCredential'}
          ],
          // additional types must be strings
          additionalItems: {
            type: 'string'
          }
        }]
      },
      proof: schemas.proof()
    }
  };
}

const envelopedVerifiableCredential = {
  title: 'Enveloped Verifiable Credential',
  type: 'object',
  additionalProperties: false,
  required: ['@context', 'id', 'type'],
  properties: {
    '@context': {
      anyOf: [{
        const: VC_CONTEXT_2
      }, {
        type: 'array',
        minItems: 1,
        maxItems: 1,
        // the first context must be the VC context
        items: [{
          const: VC_CONTEXT_2
        }]
      }]
    },
    id: {
      type: 'string'
    },
    type: {
      const: 'EnvelopedVerifiableCredential'
    }
  }
};

export function verifiablePresentation() {
  return {
    title: 'Verifiable Presentation',
    type: 'object',
    required: ['@context', 'type'],
    additionalProperties: true,
    properties: {
      '@context': vcContext,
      id: {
        type: 'string'
      },
      type: {
        anyOf: [{
          const: 'VerifiablePresentation'
        }, {
          type: 'array',
          minItems: 1,
          // this first type must be VerifiablePresentation
          items: [
            {const: 'VerifiablePresentation'}
          ],
          // additional types must be strings
          additionalItems: {
            type: 'string'
          }
        }]
      },
      verifiableCredential: {
        anyOf: [
          verifiableCredential(),
          envelopedVerifiableCredential, {
            type: 'array',
            minItems: 1,
            items: {
              anyOf: [verifiableCredential(), envelopedVerifiableCredential]
            }
          }
        ]
      },
      holder: idOrObjectWithId(),
      proof: schemas.proof()
    }
  };
}

const envelopedVerifiablePresentation = {
  title: 'Enveloped Verifiable Presentation',
  type: 'object',
  additionalProperties: false,
  required: ['@context', 'id', 'type'],
  properties: {
    '@context': {
      anyOf: [{
        const: VC_CONTEXT_2
      }, {
        type: 'array',
        minItems: 1,
        maxItems: 1,
        // the first context must be the VC context
        items: [{
          const: VC_CONTEXT_2
        }]
      }]
    },
    id: {
      type: 'string'
    },
    type: {
      const: 'EnvelopedVerifiablePresentation'
    }
  }
};

const mdocVerificationOptions = {
  title: 'mdoc Verification Options',
  type: 'object',
  required: ['caStores'],
  additionalProperties: false,
  properties: {
    caStores: {
      title: 'mdoc Certificate Authority Store IDs',
      type: 'array',
      minItems: 1,
      items: {type: 'string'}
    }
  }
};

export const verifyOptions = {
  title: 'Verify Options',
  type: 'object',
  anyOf: [{
    required: ['didResolver']
  }, {
    required: ['documentLoader']
  }, {
    required: ['mdoc']
  }, {
    // deprecated; use `mdoc` instead
    required: ['mdl']
  }, {
    required: ['returnMediaType']
  }],
  additionalProperties: false,
  properties: {
    didResolver: {
      title: 'DID Resolver',
      type: 'object',
      required: ['url'],
      additionalProperties: false,
      properties: {
        url: {
          type: 'string',
          pattern: '^https://[^.]+.[^.]+'
        }
      }
    },
    documentLoader: {
      title: 'Document Loader',
      type: 'object',
      required: ['allowRemoteContexts'],
      additionalProperties: false,
      properties: {
        allowRemoteContexts: {
          type: 'boolean'
        }
      }
    },
    mdoc: mdocVerificationOptions,
    // deprecated, use `mdoc` instead
    mdl: mdocVerificationOptions,
    returnMediaType: {
      type: 'string',
      minLength: 1,
      maxLength: 256
    }
  }
};

export const createChallengeBody = {
  title: 'Create Challenge Body',
  type: 'object',
  additionalProperties: false,
  // body must be empty
  properties: {}
};

export function verifyCredentialBody() {
  return {
    title: 'Verify Credential Body',
    type: 'object',
    required: ['verifiableCredential'],
    additionalProperties: false,
    properties: {
      options: {
        type: 'object',
        properties: {
          returnMediaType: {
            type: 'string',
            minLength: 1,
            maxLength: 256
          }
        }
      },
      verifiableCredential: {
        anyOf: [
          verifiableCredential(),
          envelopedVerifiableCredential
        ]
      }
    }
  };
}

export function verifyPresentationBody() {
  return {
    title: 'Verify Presentation Body',
    type: 'object',
    required: ['verifiablePresentation'],
    additionalProperties: false,
    properties: {
      options: {
        type: 'object',
        properties: {
          returnMediaType: {
            type: 'string',
            minLength: 1,
            maxLength: 256
          }
        }
      },
      verifiablePresentation: {
        anyOf: [
          verifiablePresentation(),
          envelopedVerifiablePresentation
        ]
      }
    }
  };
}

const sequence = {
  title: 'sequence',
  type: 'integer',
  minimum: 0,
  maximum: Number.MAX_SAFE_INTEGER - 1
};

const mdocCaStoreBody = {
  title: 'mdoc Certificate Authority Store Record',
  type: 'object',
  required: ['id', 'trustedCertificates'],
  additionalProperties: false,
  properties: {
    id: {
      title: 'CA Store ID',
      type: 'string',
      pattern: '^urn:mdoc-ca-store:'
    },
    trustedCertificates: {
      type: 'array',
      items: {type: 'string'}
    }
  }
};

const mdlCaStoreBody = {
  title: 'mDL Certificate Authority Store Record',
  type: 'object',
  required: ['id', 'trustedCertificates'],
  additionalProperties: false,
  properties: {
    id: {
      title: 'CA Store ID',
      type: 'string',
      pattern: '^urn:mdl-ca-store:'
    },
    trustedCertificates: {
      type: 'array',
      items: {type: 'string'}
    }
  }
};

export function createMdocCaStoreBody() {
  return {
    ...mdocCaStoreBody,
    title: 'createMdocCaStoreBody'
  };
}

export function updateMdocCaStoreBody() {
  return {
    ...mdocCaStoreBody,
    required: ['id', 'trustedCertificates', 'sequence'],
    properties: {
      ...mdocCaStoreBody.properties,
      sequence
    },
    title: 'updateMdocCaStoreBody'
  };
}

// deprecated use `createMdlCaStoreBody` instead
export function createMdlCaStoreBody() {
  return {
    ...mdlCaStoreBody,
    title: 'createMdlCaStoreBody'
  };
}

// deprecated use `updateMdocCaStoreBody` instead
export function updateMdlCaStoreBody() {
  return {
    ...mdlCaStoreBody,
    required: ['id', 'trustedCertificates', 'sequence'],
    properties: {
      ...mdlCaStoreBody.properties,
      sequence
    },
    title: 'updateMdlCaStoreBody'
  };
}
