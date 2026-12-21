class Post < ApplicationRecord
  has_one_attached :file
  # Слова считает очередь, открытые страницы получают готовую статью сами.
  after_create_commit { CountWordsJob.perform_later(self) }
end
