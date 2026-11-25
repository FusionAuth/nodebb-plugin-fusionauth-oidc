'use strict';

const constants = {
	name: 'fusionauth-oidc',
	callbackURL: '/auth/fusionauth-oidc/callback',
	pluginSettingsURL: '/admin/plugins/fusionauth-oidc',
};

const defaultSettings = {
	clientId: '',
	clientSecret: '',
	emailClaim: 'email',
	discoveryBaseURL: '',
	authorizationEndpoint: '',
	tokenEndpoint: '',
	userInfoEndpoint: '',
	logoutEndpoint: '',
	rolesClaim: '',
};

function isNonEmptyString(value) {
	return typeof value === 'string' && value.trim().length > 0;
}

function buildLoginPayload(profile, settings) {
	if (!profile || !isNonEmptyString(profile.sub)) {
		throw new Error('The OpenID Connect profile is missing a valid subject.');
	}

	const emailClaim = settings.emailClaim;
	const email = profile[emailClaim];
	if (!isNonEmptyString(email)) {
		throw new Error(`The OpenID Connect profile is missing a valid ${emailClaim} claim.`);
	}

	const normalizedEmail = email.trim();
	const preferredUsername = isNonEmptyString(profile.preferred_username) ?
		profile.preferred_username.trim() :
		'';
	const emailUsername = normalizedEmail.split('@')[0].trim();
	const rolesEnabled = isNonEmptyString(settings.rolesClaim);
	const roles = rolesEnabled ? profile[settings.rolesClaim] : undefined;
	const rolesAreValid = typeof roles === 'string' ||
		(Array.isArray(roles) && roles.every((role) => typeof role === 'string'));
	const isAdmin = rolesAreValid &&
		(typeof roles === 'string' ? roles === 'admin' : roles.includes('admin'));

	return {
		oAuthid: profile.sub.trim(),
		username: preferredUsername || emailUsername || normalizedEmail,
		email: normalizedEmail,
		rolesEnabled,
		isAdmin,
	};
}

function createPlugin(dependencies) {
	const {
		User,
		Groups,
		db,
		settingsStore,
		passport,
		nconf,
		winston,
		PassportOIDC,
	} = dependencies;
	const locks = new Map();
	const Oidc = {};
	let currentSettings = { ...defaultSettings };

	function withLock(key, operation) {
		const previous = locks.get(key) || Promise.resolve();
		const current = previous.catch(() => {}).then(operation);
		locks.set(key, current);
		return current.finally(() => {
			if (locks.get(key) === current) {
				locks.delete(key);
			}
		});
	}

	function normalizeSettings(settings) {
		return {
			...defaultSettings,
			...(settings || {}),
		};
	}

	function isConfigured(settings) {
		return [
			settings.clientId,
			settings.clientSecret,
			settings.emailClaim,
			settings.authorizationEndpoint,
			settings.tokenEndpoint,
			settings.userInfoEndpoint,
		].every(isNonEmptyString);
	}

	function strategyDescriptor(settings) {
		return {
			name: constants.name,
			url: `/auth/${constants.name}`,
			callbackURL: constants.callbackURL,
			icon: 'fa-openid',
			scope: ['openid', settings.emailClaim],
			checkState: true,
		};
	}

	function registerStrategy(settings) {
		const strategySettings = {
			...settings,
			callbackURL: nconf.get('url') + constants.callbackURL,
		};

		passport.use(constants.name, new PassportOIDC(
			strategySettings,
			async (req, accessToken, refreshToken, profile, done) => {
				try {
					const user = await Oidc.login(buildLoginPayload(profile, settings));
					done(null, user);
				} catch (err) {
					done(err);
				}
			}
		));
	}

	async function resolveUser(payload) {
		const existingUid = await Oidc.getUidByOAuthid(payload.oAuthid);
		if (existingUid !== null && existingUid !== undefined) {
			return existingUid;
		}

		return withLock(`email:${payload.email.toLowerCase()}`, async () => {
			const mappedUid = await Oidc.getUidByOAuthid(payload.oAuthid);
			if (mappedUid !== null && mappedUid !== undefined) {
				return mappedUid;
			}

			let uid = await User.getUidByEmail(payload.email);
			if (!uid) {
				uid = await User.create({
					username: payload.username,
					email: payload.email,
				});
			}

			await User.setUserField(uid, `${constants.name}Id`, payload.oAuthid);
			await db.setObjectField(`${constants.name}Id:uid`, payload.oAuthid, uid);
			return uid;
		});
	}

	async function synchronizeAdministrator(uid, payload) {
		if (!payload.rolesEnabled) {
			return;
		}

		const isMember = await Groups.isMember(uid, 'administrators');
		if (payload.isAdmin && !isMember) {
			await Groups.join('administrators', uid);
		} else if (!payload.isAdmin && isMember) {
			await Groups.leave('administrators', uid);
		}
	}

	Oidc.init = async function (params) {
		winston.verbose('Setting up FusionAuth OIDC bindings/routes');

		function render(req, res) {
			res.render('admin/plugins/fusionauth-oidc', {
				baseUrl: nconf.get('url'),
			});
		}

		params.router.get(constants.pluginSettingsURL, params.middleware.admin.buildHeader, render);
		params.router.get('/api/admin/plugins/fusionauth-oidc', render);
	};

	Oidc.bindStrategy = async function (strategies) {
		winston.verbose('Setting up OpenID Connect');
		currentSettings = normalizeSettings(await settingsStore.get(constants.name));

		if (!isConfigured(currentSettings)) {
			winston.info('OpenID Connect will not be available until it is configured.');
			return strategies;
		}

		registerStrategy(currentSettings);
		strategies.push(strategyDescriptor(currentSettings));
		return strategies;
	};

	Oidc.reloadStrategy = async function (data) {
		if (!data || data.plugin !== constants.name) {
			return;
		}

		currentSettings = normalizeSettings({
			...currentSettings,
			...data.settings,
		});
		if (!isConfigured(currentSettings)) {
			winston.info('OpenID Connect will not be available until it is configured.');
			return;
		}

		registerStrategy(currentSettings);
	};

	Oidc.login = async function (payload) {
		if (!payload || !isNonEmptyString(payload.oAuthid)) {
			throw new Error('The OpenID Connect profile is missing a valid subject.');
		}
		if (!isNonEmptyString(payload.email)) {
			throw new Error('The OpenID Connect profile is missing a valid email claim.');
		}

		const normalizedPayload = {
			...payload,
			oAuthid: payload.oAuthid.trim(),
			email: payload.email.trim(),
		};
		const uid = await withLock(
			`subject:${normalizedPayload.oAuthid}`,
			async () => resolveUser(normalizedPayload)
		);
		await synchronizeAdministrator(uid, normalizedPayload);
		return { uid };
	};

	Oidc.getUidByOAuthid = async function (oAuthid) {
		return db.getObjectField(`${constants.name}Id:uid`, oAuthid);
	};

	Oidc.deleteUserData = async function (data) {
		const oAuthIdToDelete = await User.getUserField(data.uid, `${constants.name}Id`);
		if (isNonEmptyString(oAuthIdToDelete)) {
			await db.deleteObjectField(`${constants.name}Id:uid`, oAuthIdToDelete);
		}
		return data;
	};

	Oidc.whitelistFields = async function (params) {
		params.whitelist.push(`${constants.name}Id`);
		return params;
	};

	Oidc.bindMenuOption = async function (header) {
		winston.verbose('Binding menu option');
		header.authentication.push({
			route: constants.pluginSettingsURL.replace('/admin', ''),
			name: 'OpenID Connect',
		});
		return header;
	};

	Oidc.redirectLogout = async function (payload) {
		if (currentSettings.logoutEndpoint) {
			winston.verbose('Changing logout to OpenID logout');
			const separator = currentSettings.logoutEndpoint.includes('?') ? '&' : '?';
			payload.next = `${currentSettings.logoutEndpoint}${separator}client_id=${encodeURIComponent(currentSettings.clientId)}`;
		}
		return payload;
	};

	return Oidc;
}

module.exports = {
	buildLoginPayload,
	createPlugin,
};
