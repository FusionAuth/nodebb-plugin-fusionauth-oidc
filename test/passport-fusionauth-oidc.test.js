'use strict';

const assert = require('node:assert/strict');
const { describe, it } = require('node:test');

const { PassportOIDC } = require('../src/passport-fusionauth-oidc');

const settings = {
	clientId: 'client-id',
	clientSecret: 'client-secret',
	emailClaim: 'email',
	authorizationEndpoint: 'https://idp.example/authorize',
	tokenEndpoint: 'https://idp.example/token',
	userInfoEndpoint: 'https://idp.example/userinfo',
	callbackURL: 'https://nodebb.example/auth/fusionauth-oidc/callback',
};

function createStrategy(get) {
	const strategy = new PassportOIDC(settings, () => {});
	strategy._oauth2 = {
		useAuthorizationHeaderforGET() {},
		get,
	};
	return strategy;
}

function getUserProfile(strategy, accessToken) {
	return new Promise((resolve) => {
		strategy.userProfile(accessToken, (err, profile) => {
			resolve({ err, profile });
		});
	});
}

describe('PassportOIDC userinfo', () => {
	it('reports a missing access token without making a request', async () => {
		let requested = false;
		const strategy = createStrategy(() => {
			requested = true;
		});

		const { err } = await getUserProfile(strategy, '');

		assert.match(err.message, /Missing access token/);
		assert.equal(requested, false);
	});

	it('handles a userinfo network failure', async () => {
		const strategy = createStrategy((url, token, callback) => {
			callback(new Error('connection reset'));
		});

		const { err } = await getUserProfile(strategy, 'access-token');

		assert.equal(err.message, 'Failed to request the userinfo endpoint.');
		assert.doesNotMatch(err.message, /access-token|connection reset/);
	});

	it('rejects a non-2xx userinfo response without response content', async () => {
		const strategy = createStrategy((url, token, callback) => {
			callback({
				statusCode: 503,
				data: '{"access_token":"sensitive"}',
			});
		});

		const { err } = await getUserProfile(strategy, 'access-token');

		assert.equal(err.message, 'The userinfo endpoint returned HTTP 503.');
		assert.doesNotMatch(err.message, /sensitive|access-token/);
	});

	it('handles a missing response object', async () => {
		const strategy = createStrategy((url, token, callback) => {
			callback(null, '{}');
		});

		const { err } = await getUserProfile(strategy, 'access-token');

		assert.equal(err.message, 'The userinfo endpoint returned no response.');
	});

	it('rejects invalid userinfo JSON', async () => {
		const strategy = createStrategy((url, token, callback) => {
			callback(null, 'not-json', { statusCode: 200 });
		});

		const { err } = await getUserProfile(strategy, 'access-token');

		assert.equal(err.message, 'The userinfo endpoint returned malformed JSON.');
	});

	it('invokes the completion callback exactly once', async () => {
		let callbackCount = 0;
		const strategy = createStrategy((url, token, callback) => {
			callback(null, '{"sub":"subject-1"}', { statusCode: 200 });
			callback(new Error('late failure'));
		});

		await new Promise((resolve, reject) => {
			strategy.userProfile('access-token', (err, profile) => {
				callbackCount += 1;
				try {
					assert.ifError(err);
					assert.deepEqual(profile, { sub: 'subject-1' });
				} catch (assertionError) {
					reject(assertionError);
					return;
				}
				setImmediate(resolve);
			});
		});

		assert.equal(callbackCount, 1);
	});
});
