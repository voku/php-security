<?php

declare(strict_types=1);

return [
    // SafeUpload, see voku\PhpSecurity\Upload\UploadRejection
    'malformed' => ':Attribute muss eine hochgeladene Datei sein.',
    'no_file' => 'Für :attribute wurde keine Datei hochgeladen.',
    'incomplete' => 'Die Datei für :attribute ist nicht vollständig angekommen. Bitte versuche es noch einmal.',
    'server_error' => 'Die Datei für :attribute konnte nicht gespeichert werden. Bitte versuche es später noch einmal.',
    'empty' => 'Die Datei für :attribute ist leer.',
    'too_large' => 'Die Datei für :attribute darf nicht größer als :max sein.',
    'name_not_allowed' => 'Der Dateiname für :attribute enthält Zeichen, die nicht erlaubt sind.',
    'type_not_allowed' => 'Die Datei für :attribute muss vom Typ :types sein.',
    'extension_not_allowed' => 'Der Dateiname für :attribute passt nicht zum Inhalt der Datei.',
    'infected' => 'Der Virenscanner hat in der Datei für :attribute Schadsoftware gefunden.',
    'not_scanned' => 'Die Datei für :attribute konnte nicht auf Viren geprüft werden. Bitte versuche es später noch einmal.',

    // PlainText
    'text' => ':Attribute muss ein Text sein.',
    'invisible' => ':Attribute enthält unsichtbare Zeichen.',
    'single_line' => ':Attribute darf keine Zeilenumbrüche oder Tabulatoren enthalten.',
    'markup' => ':Attribute darf kein HTML enthalten.',
];
