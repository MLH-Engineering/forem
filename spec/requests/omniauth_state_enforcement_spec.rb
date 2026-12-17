require "rails_helper"

RSpec.describe "OmniAuth state enforcement" do
  include OmniauthHelpers
  include OmniauthSessionHelpers

  providers = {
    "apple" => "appleid.apple.com",
    "facebook" => "www.facebook.com",
    "github" => "github.com",
    "google_oauth2" => "accounts.google.com"
  }

  let(:apple_signing_key) { OpenSSL::PKey::RSA.generate(2048) }
  let(:apple_jwk) { JWT::JWK.new(apple_signing_key, kid: "apple-test-key") }

  before do
    allow(ForemStatsClient).to receive(:increment)
    allow(Rails.error).to receive(:report)
    allow(Settings::Authentication).to receive_messages(
      providers: Authentication::Providers.available,
      apple_client_id: "com.forem.test",
      apple_key_id: "apple-key-id",
      apple_pem: OpenSSL::PKey::EC.generate("prime256v1").to_pem,
      apple_team_id: "apple-team-id",
      facebook_key: "facebook-key",
      facebook_secret: "facebook-secret",
      github_key: "github-key",
      github_secret: "github-secret",
      google_oauth2_key: "google-key",
      google_oauth2_secret: "google-secret",
    )
  end

  after { omniauth_reset_mock }

  def authorize_state
    Rack::Utils.parse_query(URI.parse(response.location).query)["state"]
  end

  def callback(provider, params)
    if provider == "apple"
      post "/users/auth/apple/callback", params: params
    else
      get "/users/auth/#{provider}/callback", params: params
    end
  end

  def expect_csrf_failure(provider)
    expect(response).to redirect_to(new_user_session_url)
    expect(ForemStatsClient).to have_received(:increment).with(
      "omniauth.failure", tags: array_including("type:csrf_detected", "provider:#{provider}")
    )
    expect(a_request(:any, /.*/)).not_to have_been_made
  end

  def apple_id_token(sub:, email:)
    payload = {
      iss: "https://appleid.apple.com",
      aud: "com.forem.test",
      sub: sub,
      email: email,
      email_verified: "true",
      iat: Time.current.to_i,
      exp: 10.minutes.from_now.to_i
    }
    JWT.encode(payload, apple_signing_key, "RS256", kid: apple_jwk.kid)
  end

  def stub_apple_token_exchange(id_token)
    stub_request(:post, "https://appleid.apple.com/auth/token").to_return(
      status: 200,
      headers: { "Content-Type" => "application/json" },
      body: { access_token: "apple-access-token", token_type: "Bearer", expires_in: 3600,
              id_token: id_token }.to_json,
    )
    stub_request(:get, "https://appleid.apple.com/auth/keys").to_return(
      status: 200,
      headers: { "Content-Type" => "application/json" },
      body: { keys: [apple_jwk.export] }.to_json,
    )
  end

  context "with the real OAuth strategies" do
    around do |example|
      OmniAuth.config.test_mode = false
      example.run
    ensure
      OmniAuth.config.test_mode = true
    end

    providers.each do |provider, authorize_host|
      describe provider do
        it "does not start sign-in from a plain GET", :aggregate_failures do
          get "/users/auth/#{provider}"

          expect(response).to redirect_to(root_path(signin: "true"))
          expect(session["omniauth.state"]).to be_nil
        end

        it "starts sign-in from a POST with a state bound to the session", :aggregate_failures do
          post "/users/auth/#{provider}"

          expect(URI.parse(response.location).host).to eq(authorize_host)
          expect(authorize_state).to be_present
          expect(session["omniauth.state"]).to eq(authorize_state)
        end

        it "does not start sign-in from a POST without a valid authenticity token", :aggregate_failures do
          ActionController::Base.allow_forgery_protection = true
          post "/users/auth/#{provider}"

          expect(response).to redirect_to(new_user_session_url)
          expect(session["omniauth.state"]).to be_nil
        ensure
          ActionController::Base.allow_forgery_protection = false
        end

        it "rejects a callback whose state was issued to another session before redeeming the code" do
          post "/users/auth/#{provider}"
          reset!

          callback(provider, code: "attacker-code", state: "attacker-state")

          expect_csrf_failure(provider)
        end

        it "rejects a callback whose state does not match the initiating session" do
          post "/users/auth/#{provider}"

          callback(provider, code: "attacker-code", state: "attacker-state")

          expect_csrf_failure(provider)
        end

        it "rejects a callback without a state" do
          post "/users/auth/#{provider}"

          callback(provider, code: "attacker-code")

          expect_csrf_failure(provider)
        end
      end
    end

    it "does not let the request choose Google's OAuth state" do
      post "/users/auth/google_oauth2?state=attacker-state"

      expect(authorize_state).not_to eq("attacker-state")
      expect(session["omniauth.state"]).to eq(authorize_state)
    end

    describe "Apple form_post callback" do
      let(:session_cookie) { Rails.application.config.session_options[:key] }

      it "signs in when the cross-site POST arrives without the session cookie", :aggregate_failures do
        post "/users/auth/apple"
        state = authorize_state
        # Browsers drop the SameSite=Lax session cookie on Apple's cross-site form_post.
        cookies.delete(session_cookie)
        stub_apple_token_exchange(apple_id_token(sub: "apple-uid-1", email: "apple-user@example.com"))

        expect do
          post "/users/auth/apple/callback", params: {
            code: "apple-code",
            state: state,
            id_token: apple_id_token(sub: "apple-uid-1", email: "apple-user@example.com"),
            user: { name: { firstName: "Ada", lastName: "Lovelace" }, email: "apple-user@example.com" }.to_json
          }
        end.to change(Identity.where(provider: "apple", uid: "apple-uid-1"), :count).by(1)

        expect(response).not_to redirect_to(new_user_session_url)
        expect(ForemStatsClient).not_to have_received(:increment).with("omniauth.failure", anything)
      end

      it "accepts the state cookie only once", :aggregate_failures do
        post "/users/auth/apple"
        state = authorize_state
        cookies.delete(session_cookie)
        stub_apple_token_exchange(apple_id_token(sub: "apple-uid-2", email: "apple-user2@example.com"))
        post "/users/auth/apple/callback", params: { code: "apple-code", state: state }
        WebMock.reset_executed_requests!

        post "/users/auth/apple/callback", params: { code: "apple-code", state: state }

        expect_csrf_failure("apple")
      end
    end
  end

  describe "CTA variant passthrough" do
    let(:payload) do
      OmniAuth::AuthHash.new(
        OmniauthHelpers::OMNIAUTH_BASIC_INFO.merge(
          provider: "github",
          uid: "cta-variant-uid",
          info: OmniauthHelpers::OMNIAUTH_BASIC_INFO[:info].merge(
            email: "cta-variant@example.com", nickname: "ctavariant",
          ),
        ),
      )
    end

    it "records the cta_variant sent with the sign-in request" do
      omniauth_sign_in(:github, payload, params: { cta_variant: "navbar_basic" })

      expect(User.find_by(email: "cta-variant@example.com").signup_cta_variant).to eq("navbar_basic")
    end

    it "no longer reads the cta_variant from the OAuth state" do
      omniauth_sign_in(:github, payload, params: { state: "navbar_basic" })

      expect(User.find_by(email: "cta-variant@example.com").signup_cta_variant).to be_blank
    end
  end
end
