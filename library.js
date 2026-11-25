'use strict';

const { createPlugin } = require('./lib/plugin');
const { PassportOIDC } = require('./src/passport-fusionauth-oidc');

module.exports = createPlugin({
	User: require.main.require('./src/user'),
	Groups: require.main.require('./src/groups'),
	db: require.main.require('./src/database'),
	settingsStore: require.main.require('./src/meta/settings'),
	passport: module.parent.require('passport'),
	nconf: module.parent.require('nconf'),
	winston: module.parent.require('winston'),
	PassportOIDC,
});
