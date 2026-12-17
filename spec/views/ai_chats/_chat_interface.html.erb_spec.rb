require "rails_helper"

RSpec.describe "ai_chats/_chat_interface" do
  let(:rendered_partial) do
    render partial: "ai_chats/chat_interface",
           locals: { title: "Buddy", greeting: "Hi", chat_context: "editor" }
    rendered
  end

  it "does not assign assistant HTML with innerHTML on the live document" do
    expect(rendered_partial).not_to include("msgDiv.innerHTML")
    expect(rendered_partial).to include("msgDiv.replaceChildren(sanitizedAssistantFragment(content))")
  end

  it "embeds a client-side tag allowlist without resource-loading tags" do
    allowlist = rendered_partial[/new Set\((\[[^\]]*\])\)/, 1]

    expect(JSON.parse(allowlist)).to match_array(MarkdownProcessor::AllowedTags::AI_CHAT)
    expect(JSON.parse(allowlist)).not_to include("img", "picture", "source", "video", "audio", "iframe")
  end
end
