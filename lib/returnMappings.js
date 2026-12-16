/*!
 * Copyright (c) 2026 Digital Bazaar, Inc.
 */
import {logger} from './logger.js';
import {problemDetails} from './problemDetails.js';

// registered return mappings, in registration order
const RETURN_MAPPINGS = [];

/**
 * Registers a return mapping. A return mapping converts the credential or
 * presentation returned by a verify request to another media type. More than
 * one mapping can be registered for a media type, e.g., one for each form it
 * can be converted from; the first one that applies is used.
 *
 * @param {object} options - Options.
 * @param {string} options.returnMediaType - The media type the mapping
 *   produces, as given in `options.returnMediaType` or
 *   `verifyOptions.returnMediaType`.
 * @param {Array|Function} options.appliesTo - Either a list of matchers
 *   `{kind, mediaType}`, where an omitted field matches anything and a
 *   payload matches if any matcher matches; or a function
 *   `({payload, kind, mediaType}) => boolean` that returns `true` (not just
 *   a truthy value) when the mapping applies. `mediaType` is the media type
 *   the payload was sent in.
 * @param {Function} options.map - An async function
 *   `({payload, kind, mediaType}) => newPayload`; it receives a copy of the
 *   payload, and must return an object. Returning anything else counts as a
 *   failed mapping. To report why a mapping failed, throw an error with
 *   `details.public: true`, such as a public BedrockError; its message is
 *   returned to the client. Any other error is only logged, by name and
 *   message.
 */
export function registerReturnMapping({
  returnMediaType, appliesTo, map
} = {}) {
  if(!(typeof returnMediaType === 'string' && returnMediaType.length > 0)) {
    throw new TypeError('"returnMediaType" must be a non-empty string.');
  }
  if(!(Array.isArray(appliesTo) || typeof appliesTo === 'function')) {
    throw new TypeError('"appliesTo" must be an array or a function.');
  }
  if(typeof map !== 'function') {
    throw new TypeError('"map" must be a function.');
  }
  RETURN_MAPPINGS.push({returnMediaType, appliesTo, map});
}

/**
 * Checks whether any return mapping is registered for a media type.
 *
 * @param {object} options - Options.
 * @param {string} options.returnMediaType - The media type to return.
 *
 * @returns {boolean} `true` if a mapping is registered.
 */
export function hasReturnMapping({returnMediaType} = {}) {
  return RETURN_MAPPINGS.some(
    mapping => mapping.returnMediaType === returnMediaType);
}

/**
 * Gets the media type to return for a verify request; the request option
 * overrides the verifier instance default.
 *
 * @param {object} options - Options.
 * @param {object} options.config - The verifier instance config.
 * @param {object} options.options - The verify request options.
 *
 * @returns {string|undefined} The media type to return, if any.
 */
export function resolveReturnMediaType({config, options} = {}) {
  return options?.returnMediaType ?? config?.verifyOptions?.returnMediaType;
}

/**
 * Converts a payload to the media type to return. A payload that is already
 * in that media type, or that no mapping for it applies to, is returned
 * unchanged. If no mapping is registered for the media type or the mapping
 * fails, the payload is returned unchanged with a problem details entry
 * describing why.
 *
 * @param {object} options - Options.
 * @param {string} options.returnMediaType - The media type to return.
 * @param {object|string} options.payload - The credential or presentation.
 * @param {string} options.kind - `credential` or `presentation`.
 * @param {string} [options.mediaType] - The media type the payload was sent
 *   in: the envelope media type for an enveloped payload, else
 *   `application/vc` or `application/vp`.
 *
 * @returns {Promise<object>} `{payload, problemDetails}`; `problemDetails`,
 *   a problem details entry, is set only when there is no mapping for the
 *   media type or the mapping failed.
 */
export async function applyReturnMapping({
  returnMediaType, payload, kind, mediaType
} = {}) {
  try {
    const mapping = RETURN_MAPPINGS.find(mapping =>
      mapping.returnMediaType === returnMediaType &&
      _appliesTo({mapping, payload, kind, mediaType}));
    if(!mapping) {
      if(hasReturnMapping({returnMediaType}) ||
        _getPayloadMediaType({payload, kind, mediaType}) === returnMediaType) {
        return {payload};
      }
      return _notApplied({
        payload, detail: `No mapping to media type "${returnMediaType}".`
      });
    }
    const mapped = await mapping.map({
      payload: structuredClone(payload), kind, mediaType
    });
    if(!(mapped !== null && typeof mapped === 'object')) {
      return _notApplied({
        payload, detail: `"${returnMediaType}": mapping returned no payload.`
      });
    }
    return {payload: mapped};
  } catch(e) {
    // only an error marked public is shown to the client; any other error
    // may carry internal details, so a generic message is returned; only its
    // name and message are logged, as other error details may hold personal
    // data from the payload
    if(e?.details?.public === true) {
      return _notApplied({
        payload, detail: `"${returnMediaType}": ${e.message}`
      });
    }
    logger.error(`Mapping to media type "${returnMediaType}" failed.`, {
      error: {name: e?.name, message: e?.message}
    });
    return _notApplied({
      payload, detail: `Mapping to media type "${returnMediaType}" failed.`
    });
  }
}

function _notApplied({payload, detail}) {
  return {
    payload,
    problemDetails: problemDetails({
      problemType: 'RETURN_MEDIA_TYPE_NOT_APPLIED', detail
    })
  };
}

// gets the media type of the payload as it would be returned without a
// mapping; this differs from the media type it was sent in when verification
// decoded the envelope, e.g., for a VC-JWT
function _getPayloadMediaType({payload, kind, mediaType}) {
  const types = [payload?.type].flat();
  if(types.includes('EnvelopedVerifiableCredential') ||
    types.includes('EnvelopedVerifiablePresentation')) {
    return mediaType;
  }
  return kind === 'presentation' ? 'application/vp' : 'application/vc';
}

function _appliesTo({mapping, payload, kind, mediaType}) {
  const {appliesTo} = mapping;
  if(typeof appliesTo === 'function') {
    return appliesTo({payload, kind, mediaType}) === true;
  }
  return appliesTo.some(matcher =>
    (matcher.kind === undefined || matcher.kind === kind) &&
    (matcher.mediaType === undefined || matcher.mediaType === mediaType));
}
