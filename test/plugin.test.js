'use strict';

const assert = require('node:assert/strict');
const { describe, it } = require('node:test');

const { buildLoginPayload, createPlugin } = require('../lib/plugin');

const configuredSettings = {
	clientId: 'client-id',
	clientSecret: 'client-secret',
	emailClaim: 'email',
	authorizationEndpoint: 'https://idp.example/authorize',
	tokenEndpoint: 'https://idp.example/token',
	userInfoEndpoint: 'https://idp.example/userinfo',
	logoutEndpoint: 'https://idp.example/logout',
	rolesClaim: 'roles',
};

function createHarness(options = {}) {
	const subjectMappings = new Map(Object.entries(options.subjectMappings || {}));
	const usersByEmail = new Map(Object.entries(options.usersByEmail || {}));
	const userFields = new Map();
	const administrators = new Set(options.administrators || []);
	const calls = {
		create: 0,
		setUserField: [],
		setObjectField: [],
		deleteObjectField: [],
		join: [],
		leave: [],
	};
	let nextUid = 100;
	let registeredStrategy;

	const User = {
		async getUidByEmail(email) {
			return usersByEmail.get(email.toLowerCase()) || null;
		},
		async create(data) {
			calls.create += 1;
			const uid = nextUid;
			nextUid += 1;
			usersByEmail.set(data.email.toLowerCase(), uid);
			return uid;
		},
		async setUserField(uid, field, value) {
			calls.setUserField.push([uid, field, value]);
			userFields.set(`${uid}:${field}`, value);
		},
		async getUserField(uid, field) {
			return userFields.get(`${uid}:${field}`) || null;
		},
	};
	const Groups = {
		async isMember(uid) {
			return administrators.has(uid);
		},
		async join(groupName, uid) {
			calls.join.push([groupName, uid]);
			administrators.add(uid);
		},
		async leave(groupName, uid) {
			calls.leave.push([groupName, uid]);
			administrators.delete(uid);
		},
	};
	const db = {
		async getObjectField(key, field) {
			return subjectMappings.has(field) ? subjectMappings.get(field) : null;
		},
		async setObjectField(key, field, value) {
			calls.setObjectField.push([key, field, value]);
			subjectMappings.set(field, value);
		},
		async deleteObjectField(key, field) {
			calls.deleteObjectField.push([key, field]);
			subjectMappings.delete(field);
		},
	};
	class FakeStrategy {
		constructor(settings, verify) {
			this.settings = settings;
			this.verify = verify;
		}
	}
	const plugin = createPlugin({
		User,
		Groups,
		db,
		settingsStore: {
			async get() {
				return options.settings || configuredSettings;
			},
		},
		passport: {
			use(name, strategy) {
				registeredStrategy = { name, strategy };
			},
		},
		nconf: {
			get() {
				return 'https://nodebb.example/community/forum';
			},
		},
		winston: {
			verbose() {},
			info() {},
		},
		PassportOIDC: FakeStrategy,
	});

	return {
		plugin,
		calls,
		subjectMappings,
		usersByEmail,
		userFields,
		administrators,
		getRegisteredStrategy: () => registeredStrategy,
	};
}

function loginPayload(overrides = {}) {
	return {
		oAuthid: 'subject-1',
		username: 'person',
		email: 'person@example.com',
		rolesEnabled: false,
		isAdmin: false,
		...overrides,
	};
}

describe('claim handling', () => {
	it('rejects a missing subject', () => {
		assert.throws(
			() => buildLoginPayload({ email: 'person@example.com' }, configuredSettings),
			/missing a valid subject/
		);
	});

	it('rejects a missing email claim', () => {
		assert.throws(
			() => buildLoginPayload({ sub: 'subject-1' }, configuredSettings),
			/missing a valid email claim/
		);
		assert.throws(
			() => buildLoginPayload({ sub: 'subject-1', email: ['person@example.com'] }, configuredSettings),
			/missing a valid email claim/
		);
	});

	it('uses only valid preferred usernames', () => {
		const payload = buildLoginPayload({
			sub: 'subject-1',
			email: 'person@example.com',
			preferred_username: {},
		}, configuredSettings);

		assert.equal(payload.username, 'person');
	});

	it('supports string and array role claims', () => {
		const stringRoles = buildLoginPayload({
			sub: 'subject-1',
			email: 'person@example.com',
			roles: 'admin',
		}, configuredSettings);
		const arrayRoles = buildLoginPayload({
			sub: 'subject-2',
			email: 'other@example.com',
			roles: ['member', 'admin'],
		}, configuredSettings);

		assert.equal(stringRoles.isAdmin, true);
		assert.equal(arrayRoles.isAdmin, true);
	});

	it('does not grant administrator access for a malformed roles claim', () => {
		const payload = buildLoginPayload({
			sub: 'subject-1',
			email: 'person@example.com',
			roles: ['admin', 42],
		}, configuredSettings);

		assert.equal(payload.rolesEnabled, true);
		assert.equal(payload.isAdmin, false);
	});
});

describe('account resolution', () => {
	it('returns the mapped user for an existing OAuth subject', async () => {
		const harness = createHarness({ subjectMappings: { 'subject-1': 7 } });

		assert.deepEqual(await harness.plugin.login(loginPayload()), { uid: 7 });
		assert.equal(harness.calls.create, 0);
		assert.equal(harness.calls.setObjectField.length, 0);
	});

	it('links an existing matching email account', async () => {
		const harness = createHarness({ usersByEmail: { 'person@example.com': 8 } });

		assert.deepEqual(await harness.plugin.login(loginPayload()), { uid: 8 });
		assert.equal(harness.calls.create, 0);
		assert.equal(harness.subjectMappings.get('subject-1'), 8);
		assert.deepEqual(harness.calls.setUserField, [[8, 'fusionauth-oidcId', 'subject-1']]);
	});

	it('creates a new user and persists the subject mapping', async () => {
		const harness = createHarness();

		assert.deepEqual(await harness.plugin.login(loginPayload()), { uid: 100 });
		assert.equal(harness.calls.create, 1);
		assert.equal(harness.subjectMappings.get('subject-1'), 100);
	});

	it('does not duplicate a user on repeated or concurrent login', async () => {
		const harness = createHarness();

		const users = await Promise.all([
			harness.plugin.login(loginPayload()),
			harness.plugin.login(loginPayload()),
			harness.plugin.login(loginPayload()),
		]);

		assert.deepEqual(users, [{ uid: 100 }, { uid: 100 }, { uid: 100 }]);
		assert.equal(harness.calls.create, 1);
	});
});

describe('administrator synchronization', () => {
	it('joins the administrators group for the admin role', async () => {
		const harness = createHarness({ subjectMappings: { 'subject-1': 7 } });

		await harness.plugin.login(loginPayload({ rolesEnabled: true, isAdmin: true }));

		assert.deepEqual(harness.calls.join, [['administrators', 7]]);
		assert.equal(harness.administrators.has(7), true);
	});

	it('leaves the administrators group when the admin role is absent', async () => {
		const harness = createHarness({
			subjectMappings: { 'subject-1': 7 },
			administrators: [7],
		});

		await harness.plugin.login(loginPayload({ rolesEnabled: true, isAdmin: false }));

		assert.deepEqual(harness.calls.leave, [['administrators', 7]]);
		assert.equal(harness.administrators.has(7), false);
	});

	it('does not change membership when no roles claim is configured', async () => {
		const harness = createHarness({
			subjectMappings: { 'subject-1': 7 },
			administrators: [7],
		});

		await harness.plugin.login(loginPayload());

		assert.equal(harness.calls.join.length, 0);
		assert.equal(harness.calls.leave.length, 0);
		assert.equal(harness.administrators.has(7), true);
	});
});

describe('user deletion cleanup', () => {
	it('removes the reverse OAuth mapping', async () => {
		const harness = createHarness({ subjectMappings: { 'subject-1': 7 } });
		harness.userFields.set('7:fusionauth-oidcId', 'subject-1');

		const data = { uid: 7 };
		assert.equal(await harness.plugin.deleteUserData(data), data);
		assert.deepEqual(harness.calls.deleteObjectField, [['fusionauth-oidcId:uid', 'subject-1']]);
		assert.equal(harness.subjectMappings.has('subject-1'), false);
	});

	it('safely handles deletion when no OAuth mapping exists', async () => {
		const harness = createHarness();

		await harness.plugin.deleteUserData({ uid: 7 });

		assert.equal(harness.calls.deleteObjectField.length, 0);
	});
});

describe('NodeBB authentication strategy', () => {
	it('returns the NodeBB 4 strategy shape with state checking enabled', async () => {
		const harness = createHarness();
		const strategies = await harness.plugin.bindStrategy([]);

		assert.deepEqual(strategies, [{
			name: 'fusionauth-oidc',
			url: '/auth/fusionauth-oidc',
			callbackURL: '/auth/fusionauth-oidc/callback',
			icon: 'fa-openid',
			scope: ['openid', 'email'],
			checkState: true,
		}]);
		assert.equal(harness.getRegisteredStrategy().name, 'fusionauth-oidc');
		assert.equal(
			harness.getRegisteredStrategy().strategy.settings.callbackURL,
			'https://nodebb.example/community/forum/auth/fusionauth-oidc/callback'
		);
	});
});
