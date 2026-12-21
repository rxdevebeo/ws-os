class CountWordsJob < ApplicationJob
  def perform(post)
    post.update_columns(words: post.body.to_s.split.size)
    Turbo::StreamsChannel.broadcast_prepend_to("posts", target: "posts", partial: "posts/post", locals: { post: })
  end
end
