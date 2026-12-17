# Hardens sign-in for the OAuth2 providers whose callback state used to be
# ignored (Apple, Facebook, GitHub and Google). See devise.rb for their setup.
module OmniauthPostOnlyRequestPhase
  # omniauth-mlh enables GET request phases globally (OmniAuth.config is shared)
  # for the MLH Core round trip. These providers must only start from a POST,
  # which omniauth-rails_csrf_protection checks for a valid authenticity token;
  # a GET falls through to OmniauthCallbacksController#passthru instead.
  def on_request_path?
    super && !request.get?
  end
end

# Apple returns to the callback with a cross-site `form_post`, which browsers
# send without the SameSite=Lax session cookie, so the OAuth state written to
# the session in the request phase cannot be read back. Keep a copy in an
# encrypted, single-use SameSite=None cookie scoped to the callback path, and
# let the standard OAuth2 state check compare against it.
module OmniauthAppleFormPostState
  STATE_COOKIE = "_forem_apple_oauth_state".freeze
  STATE_COOKIE_TTL = 10.minutes

  def request_phase
    result = super
    store_state_cookie(session["omniauth.state"])
    result
  end

  def callback_phase
    cookie_state = state_cookie_jar.encrypted[STATE_COOKIE]
    state_cookie_jar.delete(STATE_COOKIE, path: callback_path)
    session["omniauth.state"] = cookie_state if cookie_state.present?

    super
  end

  private

  def store_state_cookie(state)
    return if state.blank?

    secure = request.ssl?
    state_cookie_jar.encrypted[STATE_COOKIE] = {
      value: state,
      path: callback_path,
      expires: STATE_COOKIE_TTL,
      httponly: true,
      secure: secure,
      same_site: secure ? :none : :lax
    }
  end

  def state_cookie_jar
    ActionDispatch::Request.new(env).cookie_jar
  end
end

[
  OmniAuth::Strategies::Apple,
  OmniAuth::Strategies::Facebook,
  OmniAuth::Strategies::GitHub,
  OmniAuth::Strategies::GoogleOauth2,
].each { |strategy| strategy.prepend(OmniauthPostOnlyRequestPhase) }

OmniAuth::Strategies::Apple.prepend(OmniauthAppleFormPostState)
