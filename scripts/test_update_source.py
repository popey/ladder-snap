import unittest

from update_source import update_recipe

PIN = 'acf53997f50fee707954b048a00eaf16561cec31'
RECIPE = 'name: ladder\nversion: "0.0.23"\nparts:\n  ladder:\n    source-commit: ' + PIN + '\n'


class SourceUpdateTests(unittest.TestCase):
    def test_same_release_keeps_recipe(self):
        self.assertEqual(update_recipe(RECIPE, '0.0.23', PIN), (RECIPE, '0.0.23', False))

    def test_version_and_commit_change_together(self):
        text, old, changed = update_recipe(RECIPE, '0.0.24', 'a' * 40)
        self.assertTrue(changed)
        self.assertEqual(old, '0.0.23')
        self.assertEqual(text, RECIPE.replace('"0.0.23"', '"0.0.24"').replace(PIN, 'a' * 40))

    def test_moved_existing_tag_rejected(self):
        with self.assertRaises(ValueError):
            update_recipe(RECIPE, '0.0.23', 'a' * 40)

    def test_downgrade_rejected(self):
        with self.assertRaises(ValueError):
            update_recipe(RECIPE, '0.0.22', 'a' * 40)

    def test_invalid_remote_values_rejected(self):
        for tag, commit in [('0.0.24\ninjected=true', PIN), ('../../main', PIN),
                            ('0.0.24-rc1', PIN), ('0.0.24', 'a' * 39 + '\n')]:
            with self.subTest(tag=tag, commit=commit), self.assertRaises(ValueError):
                update_recipe(RECIPE, tag, commit)

    def test_ambiguous_recipe_rejected(self):
        with self.assertRaises(ValueError):
            update_recipe(RECIPE + '\n    source-commit: ' + PIN + '\n', '0.0.24', 'a' * 40)


if __name__ == '__main__':
    unittest.main()
