import { makeProject } from '@motion-canvas/core';
import outro from './scenes/outro?scene';
import parse from './scenes/parse?scene';
import translate from './scenes/translate?scene';

export default makeProject({ scenes: [parse, translate, outro] });
