import OAuth2Strategy = require('passport-oauth2');

export interface PassportOIDCSettings {
	clientId: string;
	clientSecret: string;
	emailClaim: string;
	authorizationEndpoint: string;
	tokenEndpoint: string;
	userInfoEndpoint: string;
	callbackURL: string;
}

export class PassportOIDC extends OAuth2Strategy {
	public name = 'passport-oidc';

	constructor(private settings: PassportOIDCSettings, verifyFunction: OAuth2Strategy.VerifyFunctionWithRequest) {
		super({
			clientID: settings.clientId,
			clientSecret: settings.clientSecret,
			callbackURL: settings.callbackURL,
			authorizationURL: settings.authorizationEndpoint,
			tokenURL: settings.tokenEndpoint,
			scope: ['openid', settings.emailClaim],
			passReqToCallback: true,
		}, verifyFunction);
	}

	// Just to remember these exist
	// tokenParams(options: any): object {
	// 	return super.tokenParams(options);
	// }

	// Just to remember these exist
	// authorizationParams(options: any): object {
	// 	return super.authorizationParams(options);
	// }

	userProfile(accessToken: string, done: (err?: (Error | null), profile?: any) => void): void {
		let completed = false;
		const complete = (err?: Error | null, profile?: any): void => {
			if (completed) {
				return;
			}
			completed = true;
			done(err, profile);
		};

		if (!accessToken) {
			complete(new Error('Missing access token; cannot request the userinfo endpoint.'));
			return;
		}

		this._oauth2.useAuthorizationHeaderforGET(true);
		this._oauth2.get(this.settings.userInfoEndpoint, accessToken, (err, body, res) => {
			if (err) {
				const statusCode = typeof err.statusCode === 'number' ? err.statusCode : undefined;
				complete(statusCode ?
					new Error(`The userinfo endpoint returned HTTP ${statusCode}.`) :
					new Error('Failed to request the userinfo endpoint.'));
				return;
			}

			if (!res) {
				complete(new Error('The userinfo endpoint returned no response.'));
				return;
			}

			if (!res.statusCode || res.statusCode < 200 || res.statusCode > 299) {
				complete(new Error(`The userinfo endpoint returned HTTP ${res.statusCode || 'unknown'}.`));
				return;
			}

			try {
				complete(null, JSON.parse(String(body)));
			} catch (err) {
				complete(new Error('The userinfo endpoint returned malformed JSON.'));
			}
		});
	}
}

export default PassportOIDC;
